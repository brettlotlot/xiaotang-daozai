//! HTTPS 数据源的授权校验和受控读取。脚本只接收响应正文。
use super::{
    source_read::{check_cancelled, read_text, SourceGrant},
    SourceInput, Values,
};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use url::{Host, Url};

const LIMIT: u64 = 256 * 1024;
const EXCHANGE_LIMIT: u64 = 32 * 1024;
const EXCHANGE_TTL_MAX: u64 = 7 * 86400;
const EXCHANGE_RETRY: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);
const ADDRESS_ERROR: &str = "请输入白名单域名下的 HTTPS 地址，端口使用 443";
const USER_ADDRESS_ERROR: &str = "请输入 HTTPS 数据源的完整域名和地址，端口使用 443";
const SERVICE: &str = "daozai.plugin-https-source";
pub(super) const MIN_REFRESH_SECONDS: u32 = 60;
pub(super) const MAX_REFRESH_SECONDS: u32 = 86400;
pub(super) const REFRESH_FIELD: &str = "";

// 动作触发来源：请求体模板与单次请求的上限。
const BODY_LIMIT: usize = 32 * 1024;
const FIELD_LIMIT: usize = 8 * 1024;
const MAX_BODY_DEPTH: usize = 8;
const MAX_BODY_STRING: usize = 2048;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum RequestMethod {
    #[default]
    Get,
    Post,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum SourceTrigger {
    #[default]
    Timer,
    Action,
}

impl RequestMethod {
    fn is_get(&self) -> bool {
        *self == Self::Get
    }
}

impl SourceTrigger {
    fn is_timer(&self) -> bool {
        *self == Self::Timer
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Network {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub(super) user_url: bool,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub(super) user_post: bool,
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub(super) allow_private: bool,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) url: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) sources: Option<Vec<NetworkSource>>,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) credential: Option<Credential>,
    #[serde(default, deserialize_with = "super::present_value", skip_serializing_if = "Option::is_none")]
    pub(super) credentials: Option<Vec<Credential>>,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) min_refresh_seconds: Option<u32>,
    /// 用户自定义地址模式：整串 URL 由设置项提供，允许 http/内网 IP/自定义端口。
    /// 仅对「仅点击触发的一次性 POST」来源生效；普通声明式来源的白名单逻辑不变。
    #[serde(default)]
    pub(super) custom_address: bool,
}

// body 是 serde_json::Value，只实现 PartialEq（Number 可能是浮点），
// 因此本结构体不再派生 Eq；SourceGrant 同步去掉 Eq。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct NetworkSource {
    pub(super) key: String,
    pub(super) url: String,
    #[serde(default, deserialize_with = "super::present_value", skip_serializing_if = "Option::is_none")]
    pub(super) credential: Option<String>,
    #[serde(default, deserialize_with = "super::source_request::read_headers", skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "RequestMethod::is_get")]
    pub(super) method: RequestMethod,
    #[serde(default, skip_serializing_if = "SourceTrigger::is_timer")]
    pub(super) trigger: SourceTrigger,
    #[serde(default, deserialize_with = "super::present_value", skip_serializing_if = "Option::is_none")]
    pub(super) on_action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) fields: Vec<String>,
    #[serde(default, deserialize_with = "super::present_value", skip_serializing_if = "Option::is_none")]
    pub(super) body: Option<Value>,
}

impl NetworkSource {
    /// 仅由用户点击触发的一次性请求来源。
    pub(super) fn is_action_source(&self) -> bool {
        self.trigger == SourceTrigger::Action
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attribution {
    pub(super) label: String,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) url: Option<String>,
}

impl Attribution {
    pub(super) fn valid(&self, network: &Network) -> bool {
        !self.label.trim().is_empty()
            && self.label.chars().count() <= 80
            && !self.label.chars().any(char::is_control)
            && self.url.as_ref().is_none_or(|url| network.address(url).is_ok())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credential {
    #[serde(default, deserialize_with = "super::present_value", skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    pub(super) label: String,
    pub(super) header: String,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    prefix: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::present_value",
        skip_serializing_if = "Option::is_none"
    )]
    exchange: Option<Exchange>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    url: String,
    method: ExchangeMethod,
    body: BTreeMap<String, String>,
    token_path: String,
    expires_in_path: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum ExchangeMethod {
    Post,
}

impl Network {
    pub(super) fn credential_slots(&self) -> impl Iterator<Item = (&str, &Credential)> {
        self.credential.iter().map(|credential| ("", credential))
            .chain(self.credentials.iter().flatten().filter_map(|credential| {
                Some((credential.id.as_deref()?, credential))
            }))
    }

    fn credential_for(&self, source: Option<&NetworkSource>) -> Option<&Credential> {
        let slot = source.and_then(|source| source.credential.as_deref()).unwrap_or_default();
        self.credential_slots().find(|(id, _)| *id == slot).map(|(_, credential)| credential)
    }

    pub(super) fn valid(&self, settings: &Values) -> bool {
        // 用户自定义地址是独立的授权模型：整串 URL 来自设置项，不走域名白名单，
        // 也不与上游的 userUrl/userPost/allowPrivate 授权叠加（否则两套规则互相矛盾）。
        // 两套授权模式互斥；自定义地址只豁免白名单，不豁免通用请求校验。
        if self.custom_address
            && (self.user_url || self.user_post || self.allow_private
                || self.url.is_some() || self.credentials.is_some())
        {
            return false;
        }
        if self.user_url {
            return !self.allow_private && self.hosts.is_empty() && self.url.is_none() && self.sources.is_none()
                && self.credentials.is_none()
                && (!self.user_post || self.min_refresh_seconds.is_none())
                && self.credential.as_ref().is_none_or(|config| {
                    config.id.is_none() && config.exchange.is_none() && config.valid()
                })
                && self.min_refresh_seconds.is_none_or(|seconds| {
                    (MIN_REFRESH_SECONDS..=MAX_REFRESH_SECONDS).contains(&seconds)
                });
        }
        // 自定义地址与普通白名单共用下面的 sources/请求校验，不能提前返回。
        if self.custom_address
            && (!self.hosts.is_empty()
                || !self.sources.as_ref().is_some_and(|sources| {
                    sources.iter().all(NetworkSource::is_action_source)
                }))
        {
            return false;
        }
        !self.user_post && (!self.allow_private || (self.sources.is_none() && self.credentials.is_none()
            && self.credential.as_ref().is_none_or(|credential| credential.exchange.is_none())))
            && (self.custom_address || (1..=4).contains(&self.hosts.len()))
            && self.hosts.iter().enumerate().all(|(i, host)| {
                valid_host(host)
                    && !self.hosts[..i]
                        .iter()
                        .any(|other| other.eq_ignore_ascii_case(host))
            })
            && self
                .url
                .as_deref()
                .is_none_or(|url| self.address(url).is_ok())
            && self.credential.as_ref().is_none_or(|credential| credential.id.is_none())
            && self.credentials.as_ref().is_none_or(|credentials| {
                let mut ids = BTreeSet::new();
                self.credential.is_none() && self.sources.is_some() && (1..=3).contains(&credentials.len())
                    && credentials.iter().all(|credential| credential.id.as_deref().is_some_and(|id| {
                        id.len() <= 40 && id.starts_with(|c: char| c.is_ascii_alphabetic())
                            && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                            && ids.insert(id.to_ascii_lowercase())
                    }))
            })
            && self.credential_slots().all(|(_, credential)| {
                credential.valid() && credential.exchange.as_ref().is_none_or(|exchange| exchange.valid(&self.hosts))
            })
            && self.min_refresh_seconds.is_none_or(|seconds| {
                (MIN_REFRESH_SECONDS..=MAX_REFRESH_SECONDS).contains(&seconds)
            })
            && self.sources.as_ref().is_none_or(|sources| {
                let mut keys = BTreeSet::new();
                self.url.is_none()
                    && (1..=3).contains(&sources.len())
                    && sources.iter().all(|source| {
                        let credential = self.credential_for(Some(source));
                        valid_key(&source.key)
                            && keys.insert(&source.key)
                            && (source.credential.is_none() || self.credentials.is_some() && credential.is_some())
                            && super::source_request::valid_headers(&source.headers)
                            && credential.is_none_or(|config| source.headers.keys().all(|name| !name.eq_ignore_ascii_case(&config.header)))
                            && self.valid_request(source)
                            && self.expand(&source.url, settings).is_ok()
                            // 整串 URL 模板只在「用户自定义地址 + 仅点击触发」下允许。
                            && whole_url_setting(&source.url)
                                .is_none_or(|_| self.custom_address && source.is_action_source())
                    })
            })
    }

    /// 动作触发来源的额外校验：POST 与「仅点击触发」绑定，请求体模板只能引用允许的表单字段。
    fn valid_request(&self, source: &NetworkSource) -> bool {
        let post = source.method == RequestMethod::Post;
        let oneshot = source.trigger == SourceTrigger::Action;
        if post != oneshot {
            return false;
        }
        if !post {
            return source.body.is_none() && source.on_action.is_none() && source.fields.is_empty();
        }
        if source.body.is_none()
            || source.on_action.as_deref().is_none_or(|id| !valid_key(id))
            || source.fields.is_empty()
            || source.fields.len() > 8
            || source.fields.iter().any(|field| !valid_key(field))
            // 短效令牌换取依赖定时缓存；一次性动作请求不走缓存，
            // 明确拒绝，避免把长期主密钥当成令牌直接发往接口。
            || self.credential_for(Some(source)).is_some_and(|config| config.exchange.is_some())
        {
            return false;
        }
        source.body.as_ref().is_some_and(|body| {
            body.is_object() && valid_body(body, &source.fields, 0)
        })
    }

    /// 找到与本次点击匹配的一次性来源。
    pub(super) fn action_source(&self, action: &str) -> Option<&NetworkSource> {
        self.sources.as_ref()?.iter().find(|source| {
            source.trigger == SourceTrigger::Action
                && source.on_action.as_deref() == Some(action)
        })
    }

    /// 是否存在只能由用户点击触发的来源。这类来源没有定时就绪状态，
    /// 宿主不能用「数据源未就绪」把整张状态页撤下。
    pub(super) fn has_action_source(&self) -> bool {
        self.sources.as_ref().is_some_and(|sources| {
            sources.iter().any(|source| source.trigger == SourceTrigger::Action)
        })
    }

    /// 由宿主发一次动作请求；脚本只拿到响应正文。不写入 FetchState 缓存与退避。
    pub(super) fn read_action(
        &self,
        id: &str,
        source: &NetworkSource,
        settings: &Values,
        form: &Values,
        cancelled: &AtomicBool,
    ) -> io::Result<Option<String>> {
        check_cancelled(cancelled)?;
        let now = chrono::Utc::now();
        let started = Instant::now();
        let deadline = started + TIMEOUT;
        let remaining = request_budget(deadline)?;
        let url = self.expand_at(&source.url, settings, now)?;
        let template = source.body.as_ref().ok_or_else(|| io::Error::other("请求体模板缺失"))?;
        let body = expand_body(template, settings, form, now)?;
        let secret = match self.credential_for(Some(source)) {
            Some(config) => {
                let key = secret_key(id, source.credential.as_deref().unwrap_or_default());
                let Some(raw) = load_secret(&key)? else {
                    return Ok(None);
                };
                let value = config.header_value(&raw)?;
                Some((config.header.clone(), raw, value))
            }
            None => None,
        };
        let agent = if self.custom_address {
            custom_agent()
        } else {
            https_agent(deadline, false)
        };
        let mut request = match source.method {
            RequestMethod::Get => agent.get(url.as_str()),
            RequestMethod::Post => agent.post(url.as_str()),
        }
        .timeout(remaining)
        .set("Accept", "application/json, text/plain")
        .set("Accept-Encoding", "identity");
        for (name, value) in &source.headers {
            request = request.set(name.as_str(), value.as_str());
        }
        if source.method == RequestMethod::Post {
            request = request.set("Content-Type", "application/json; charset=utf-8");
        }
        if let Some((header, _, value)) = &secret {
            request = request.set_sensitive(header.as_str(), value.as_str());
        }
        check_cancelled(cancelled)?;
        let response = if source.method == RequestMethod::Post {
            request.send_string(&body)
        } else {
            request.call()
        }
        .map_err(|_| io::Error::other("HTTPS 数据源无法读取"))?;
        let text = response_text(response, cancelled)?;
        if secret.as_ref().is_some_and(|(_, raw, _)| contains_secret(&text, raw)) {
            return Err(io::Error::other("HTTPS 数据源返回了凭据"));
        }
        Ok(Some(text))
    }

    pub(super) fn only_hosts(&self) -> bool {
        !self.user_url && !self.user_post && !self.allow_private && self.url.is_none()
            && self.sources.is_none()
            && self.credential.is_none()
            && self.credentials.is_none()
            && self.min_refresh_seconds.is_none()
    }

    pub(super) fn same_authorization(&self, other: &Self) -> bool {
        self.user_url == other.user_url && self.user_post == other.user_post
            && self.allow_private == other.allow_private && self.hosts == other.hosts
            && self.sources == other.sources
            && self.url == other.url
            && self.credential == other.credential
            && self.credentials == other.credentials
    }

    pub(super) fn refresh_seconds(&self, default: u32, preference: Option<u32>) -> u32 {
        let Some(min) = self.min_refresh_seconds else {
            return default;
        };
        preference.unwrap_or(default).clamp(min, MAX_REFRESH_SECONDS)
    }

    pub(super) fn address(&self, raw: &str) -> io::Result<Url> {
        if self.custom_address {
            custom_url(raw).ok_or_else(|| io::Error::other("自定义网关地址无效"))
        } else {
            allowed_url(raw, &self.hosts).ok_or_else(|| io::Error::other(ADDRESS_ERROR))
        }
    }

    pub(super) fn source_address(&self, raw: &str) -> io::Result<Url> {
        if self.user_url {
            https_url(raw).ok_or_else(|| io::Error::other(USER_ADDRESS_ERROR))
        } else {
            self.address(raw)
        }
    }

    pub(super) fn same_user_destination(&self, approved: Option<&SourceGrant>, proposed: &str) -> bool {
        match approved {
            Some(SourceGrant::HttpsPost { url }) if self.user_post => self.source_address(proposed.trim()).is_ok_and(|new| new.as_str() == url),
            Some(SourceGrant::Https { url }) if self.user_url && !self.user_post =>
                self.source_address(url).ok().zip(self.source_address(proposed.trim()).ok())
                    .is_some_and(|(old, new)| old.origin() == new.origin()),
            _ => false,
        }
    }

    pub(super) fn grant(&self, raw: &str) -> io::Result<SourceGrant> {
        if let Some(sources) = &self.sources {
            return Ok(SourceGrant::HttpsSources {
                hosts: self.hosts.clone(),
                sources: sources.clone(),
            });
        }
        let url = self.source_address(raw.trim())?.into();
        Ok(if self.user_post { SourceGrant::HttpsPost { url } } else { SourceGrant::Https { url } })
    }

    pub(super) fn private_grant(&self, raw: &str, address: &str) -> io::Result<SourceGrant> {
        let ip = address.trim().parse::<IpAddr>().ok().filter(|ip| private_ip(*ip))
            .filter(|_| self.allow_private && !self.user_post)
            .ok_or_else(|| io::Error::other("请输入授权域名对应的内网 IPv4 或 IPv6 地址"))?;
        Ok(SourceGrant::HttpsPrivate { url: self.source_address(raw.trim())?.into(), ip })
    }

    pub(super) fn accepts(&self, grant: &SourceGrant) -> bool {
        match grant {
            SourceGrant::Https { url } => !self.user_post && self.sources.is_none() && self.source_address(url).is_ok(),
            SourceGrant::HttpsPost { url } => self.user_post && self.source_address(url).is_ok(),
            SourceGrant::HttpsPrivate { url, ip } => self.allow_private && private_ip(*ip) && self.source_address(url).is_ok(),
            SourceGrant::HttpsSources { hosts, sources } => {
                self.hosts == *hosts && self.sources.as_ref() == Some(sources)
            }
            _ => false,
        }
    }

    fn expand(&self, raw: &str, settings: &Values) -> io::Result<Url> {
        self.expand_at(raw, settings, chrono::Utc::now())
    }

    fn expand_at(&self, raw: &str, settings: &Values, now: chrono::DateTime<chrono::Utc>) -> io::Result<Url> {
        self.address(&expand_url(raw, settings, now).ok_or_else(|| io::Error::other(ADDRESS_ERROR))?)
    }

    pub(super) fn same_source_urls(&self, previous: &Values, current: &Values) -> bool {
        let now = chrono::Utc::now();
        self.sources.as_ref().is_some_and(|sources| sources.iter().all(|source| {
            self.expand_at(&source.url, previous, now).ok().is_some_and(|url| {
                self.expand_at(&source.url, current, now).ok().as_ref() == Some(&url)
            })
        }))
    }

    pub(super) fn read_single(
        &self,
        id: &str,
        raw: &str,
        private: Option<IpAddr>,
        cancelled: &AtomicBool,
        fetch: &mut FetchState,
        interval: Duration,
    ) -> SourceInput {
        fetch.read("", Instant::now(), interval, |cache| {
            self.source_address(raw).and_then(|url| self.read_address(id, url, None, private, cancelled, cache, || load_secret(id)))
        })
    }

    pub(super) fn read_sources(
        &self,
        id: &str,
        settings: &Values,
        cancelled: &AtomicBool,
        fetch: &mut FetchState,
        interval: Duration,
    ) -> SourceInput {
        let now = chrono::Utc::now();
        let sources = self.sources.as_deref().unwrap_or_default();
        // 动作触发来源不参与定时读取：它们只在用户点击时发一次请求，
        // 既没有缓存也没有退避；在 sources 里保留 Unconfigured 占位即可。
        let timed: Vec<NetworkSource> = sources.iter()
            .filter(|source| source.trigger == SourceTrigger::Timer)
            .cloned().collect();
        let started = Instant::now();
        let mut result = if timed.is_empty() {
            SourceInput::Multiple(BTreeMap::new())
        } else if timed.iter().all(|source| fetch.attempts.get(&source.key).is_some_and(|attempt| attempt.due > started)) {
            SourceInput::Multiple(timed.iter().map(|source| (source.key.clone(), fetch.attempts[&source.key].state.clone())).collect())
        } else {
            let secrets: BTreeMap<_, _> = self.credential_slots()
                .map(|(slot, _)| (slot, load_secret(&secret_key(id, slot)))).collect();
            let protected: Vec<_> = secrets.values().filter_map(|value| value.as_ref().ok()?.as_deref())
                .filter(|value| validate_secret(value).is_ok()).collect();
            fetch.read_sources(&timed, Instant::now, interval, &protected, |source, cache| {
                self.expand_at(&source.url, settings, now)
                    .and_then(|url| self.read_address(id, url, Some(source), None, cancelled, cache, || {
                        secrets[source.credential.as_deref().unwrap_or_default()].as_ref().cloned()
                            .map_err(|_| io::Error::other("无法读取数据源密钥"))
                    }))
            })
        };
        if let SourceInput::Multiple(map) = &mut result {
            for source in sources.iter().filter(|source| source.trigger == SourceTrigger::Action) {
                map.entry(source.key.clone()).or_insert(SourceInput::Unconfigured);
            }
        }
        result
    }

    pub(super) fn cached_sources(&self, fetch: &FetchState) -> Option<SourceInput> {
        let sources = self.sources.as_ref()?;
        let timed: Vec<_> = sources.iter().filter(|source| source.trigger == SourceTrigger::Timer).collect();
        let source = SourceInput::Multiple(sources.iter().map(|source| {
            let value = if source.trigger == SourceTrigger::Action {
                SourceInput::Unconfigured
            } else {
                fetch.attempts.get(&source.key).map_or(SourceInput::Offline, |attempt| attempt.state.clone())
            };
            (source.key.clone(), value)
        }).collect());
        // 只有动作来源时也算「已有缓存」：避免每次刷新都占用后台名额去读空来源。
        (source.ready() || timed.is_empty()).then_some(source)
    }

    fn read_address(&self, id: &str, url: Url, source: Option<&NetworkSource>, private: Option<IpAddr>, cancelled: &AtomicBool,
        cache: &mut ExchangeCache, read_secret: impl FnOnce() -> io::Result<Option<String>>) -> io::Result<Option<String>> {
        check_cancelled(cancelled)?;
        let started = Instant::now();
        let deadline = started + TIMEOUT;
        let secret = match self.credential_for(source) {
            Some(config) => {
                let Some(raw) = read_secret()? else { return Ok(None) };
                let token = config.exchange.as_ref().map(|exchange| {
                    validate_secret(&raw)?;
                    cache.token(&raw, started, || exchange.read(&self.hosts, &raw, deadline, cancelled)).map(str::to_owned)
                }).transpose()?;
                if token.is_some() && !cache.unexpired(Instant::now()) {
                    return Err(io::Error::other("换取的凭据已失效"));
                }
                let value = config.header_value(token.as_deref().unwrap_or(&raw))?;
                Some((&config.header, raw, token, value))
            }
            None => None,
        };
        let gold = id == "daozai.gold" && url.host_str() == Some("xaus.com")
            && url.path() == "/api/v1/spot" && secret.is_none();
        let remaining = request_budget(deadline)?;
        let agent = https_agent_with_address(deadline, gold, private);
        let mut request = agent
            .get(url.as_str())
            .timeout(remaining)
            .set("Accept", "application/json, text/plain")
            .set("Accept-Encoding", "identity");
        if let Some(source) = source {
            for (name, value) in &source.headers {
                request = request.set(name, value);
            }
        }
        if let Some((header, _, _, value)) = &secret {
            request = request.set_sensitive(header, value);
        }
        check_cancelled(cancelled)?;
        let response = request.call().map_err(|error| fetch_error_for(error, private.is_some()))?;
        let text = response_text(response, cancelled)?;
        if secret
            .as_ref()
            .is_some_and(|(_, raw, token, _)| {
                contains_secret(&text, raw) || token.as_ref().is_some_and(|token| contains_secret(&text, token))
            })
        {
            return Err(io::Error::other("HTTPS 数据源返回了凭据"));
        }
        Ok(Some(text))
    }

    pub(super) fn post(&self, id: &str, grant: &SourceGrant, body: &Value, cancelled: &AtomicBool) -> io::Result<Value> {
        use super::source_write::{rate_limit, valid_body};
        let SourceGrant::HttpsPost { url } = grant else { return Err(io::Error::other("请先授权 HTTPS 提交地址")); };
        if !self.accepts(grant) || !valid_body(body) {
            return Err(io::Error::other("HTTPS 提交地址或 JSON 内容无效"));
        }
        let url = self.source_address(url)?;
        check_cancelled(cancelled)?;
        rate_limit(id, Instant::now())?;
        let timeout = Duration::from_secs(20);
        let agent = https_agent(Instant::now() + timeout, false);
        let mut request = agent.post(url.as_str()).timeout(timeout).set("Accept", "application/json")
            .set("Content-Type", "application/json").set("Accept-Encoding", "identity");
        let secret = if let Some(credential) = &self.credential {
            let raw = load_secret(id)?.ok_or_else(|| io::Error::other("请先填写 HTTPS 提交密钥"))?;
            request = request.set_sensitive(&credential.header, &credential.header_value(&raw)?);
            Some(raw)
        } else { None };
        check_cancelled(cancelled)?;
        let response = request.send_string(&body.to_string()).map_err(fetch_error)?;
        if !(200..300).contains(&response.status()) {
            return Err(io::Error::other("HTTPS 提交不允许重定向"));
        }
        let status = response.status();
        let text = response_text(response, cancelled)?;
        if secret.as_deref().is_some_and(|secret| contains_secret(&text, secret)) {
            return Err(io::Error::other("HTTPS 提交回执包含密钥"));
        }
        let body: Value = serde_json::from_str(&text).map_err(|_| io::Error::other("HTTPS 提交回执不是有效 JSON"))?;
        Ok(serde_json::json!({"status":status,"body":body}))
    }
}

fn https_agent(deadline: Instant, gold: bool) -> ureq::Agent {
    https_agent_with_address(deadline, gold, None)
}

fn https_agent_with_address(deadline: Instant, gold: bool, private: Option<IpAddr>) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout_connect(TIMEOUT)
        .resolver(move |address: &str| resolve_https(address, deadline, gold, private))
        .build()
}

/// 用户自定义地址：允许 http/https、域名或 IP、任意端口，使用系统默认 DNS。
/// 不挂 `resolve_public`，否则内网 IP 与非 443 端口会被过滤掉。
fn custom_url(raw: &str) -> Option<Url> {
    if raw.len() > 2048 || raw.chars().any(|c| c.is_control() || c == '\\') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return None;
    }
    Some(url)
}

fn custom_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout_connect(TIMEOUT)
        .build()
}

fn request_budget(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "HTTPS 数据源读取超时"));
    }
    Ok(remaining)
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
pub(super) enum SourceFailure {
    HttpStatus(u16),
    Dns,
    PublicAddressRequired,
    PrivateAddressMismatch,
    Timeout,
    Connection,
}

impl SourceFailure {
    pub(super) fn description(self) -> String {
        match self {
            Self::HttpStatus(code) => crate::tr!("服务返回 HTTP {}", "The service returned HTTP {}"; code),
            Self::Dns => crate::tr!("域名解析失败", "DNS resolution failed").into(),
            Self::PublicAddressRequired => crate::tr!("域名没有解析到允许的公网地址", "The domain did not resolve to an allowed public address").into(),
            Self::PrivateAddressMismatch => crate::tr!("域名没有解析到已授权的内网地址", "The domain did not resolve to the approved private address").into(),
            Self::Timeout => crate::tr!("HTTPS 数据源读取超时", "The HTTPS source timed out").into(),
            Self::Connection => crate::tr!("无法连接 HTTPS 数据源", "Could not connect to the HTTPS source").into(),
        }
    }
}

impl std::fmt::Display for SourceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.description())
    }
}

impl std::error::Error for SourceFailure {}

fn fetch_error(error: ureq::Error) -> io::Error {
    fetch_error_for(error, false)
}

fn fetch_error_for(error: ureq::Error, private: bool) -> io::Error {
    use std::error::Error as _;
    let failure = match error {
        ureq::Error::Status(code, _) => SourceFailure::HttpStatus(code),
        ureq::Error::Transport(transport) => {
            let io_kind = transport.source().and_then(|cause| cause.downcast_ref::<io::Error>()).map(io::Error::kind);
            match (transport.kind(), io_kind) {
                (_, Some(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)) => SourceFailure::Timeout,
                (ureq::ErrorKind::Dns, Some(io::ErrorKind::PermissionDenied)) => if private {
                    SourceFailure::PrivateAddressMismatch
                } else { SourceFailure::PublicAddressRequired },
                (ureq::ErrorKind::Dns, _) => SourceFailure::Dns,
                _ => SourceFailure::Connection,
            }
        }
    };
    io::Error::other(failure)
}

pub(super) fn contains_secret(text: &str, secret: &str) -> bool {
    fn matches(value: &Value, secret: &str) -> bool {
        match value {
            Value::String(text) => text.contains(secret),
            Value::Array(items) => items.iter().any(|item| matches(item, secret)),
            Value::Object(fields) => fields.iter().any(|(key, value)| key.contains(secret) || matches(value, secret)),
            _ => false,
        }
    }
    text.contains(secret)
        || text.contains('\\') && serde_json::from_str::<Value>(text).is_ok_and(|value| matches(&value, secret))
}

fn valid_body_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 40
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn sensitive_setting(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["key", "secret", "token", "password", "credential"]
        .iter()
        .any(|part| key.contains(part))
}

fn valid_body_placeholders(text: &str, fields: &[String]) -> bool {
    let mut rest = text;
    while let Some(index) = rest.find(['{', '}']) {
        let (_, tail) = rest.split_at(index);
        if !tail.starts_with('{') {
            return false;
        }
        let Some(end) = tail.find('}') else {
            return false;
        };
        let key = &tail[1..end];
        let allowed = if let Some(setting) = key.strip_prefix("settings.") {
            !setting.is_empty() && !sensitive_setting(setting)
        } else if let Some(time) = key.strip_prefix("time.") {
            !time.is_empty()
        } else if let Some(field) = key.strip_prefix("form.") {
            fields.iter().any(|allowed| allowed == field)
        } else {
            false
        };
        if !allowed {
            return false;
        }
        rest = &tail[end + 1..];
    }
    true
}

fn valid_body(value: &Value, fields: &[String], depth: usize) -> bool {
    if depth > MAX_BODY_DEPTH {
        return false;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => {
            text.chars().count() <= MAX_BODY_STRING && valid_body_placeholders(text, fields)
        }
        Value::Array(items) => {
            items.len() <= 64 && items.iter().all(|item| valid_body(item, fields, depth + 1))
        }
        Value::Object(map) => {
            map.len() <= 64
                && map.iter().all(|(key, item)| {
                    valid_body_key(key) && valid_body(item, fields, depth + 1)
                })
        }
    }
}

/// 先展开成 Value，再一次性序列化，让引号、换行和反斜杠由 serde_json 统一转义。
fn expand_body(
    template: &Value,
    settings: &Values,
    form: &Values,
    now: chrono::DateTime<chrono::Utc>,
) -> io::Result<String> {
    let value = expand_body_value(template, settings, form, now, 0)?;
    let text = serde_json::to_string(&value).map_err(|_| io::Error::other("无法构建请求体"))?;
    if text.len() > BODY_LIMIT {
        return Err(io::Error::other("请求体过大"));
    }
    Ok(text)
}

fn expand_body_value(
    template: &Value,
    settings: &Values,
    form: &Values,
    now: chrono::DateTime<chrono::Utc>,
    depth: usize,
) -> io::Result<Value> {
    if depth > MAX_BODY_DEPTH {
        return Err(io::Error::other("请求体模板过深"));
    }
    match template {
        Value::String(text) => Ok(Value::String(expand_body_string(text, settings, form, now)?)),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(expand_body_value(item, settings, form, now, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                out.insert(key.clone(), expand_body_value(item, settings, form, now, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn expand_body_string(
    text: &str,
    settings: &Values,
    form: &Values,
    now: chrono::DateTime<chrono::Utc>,
) -> io::Result<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(index) = rest.find(['{', '}']) {
        let (literal, tail) = rest.split_at(index);
        out.push_str(literal);
        if !tail.starts_with('{') {
            return Err(io::Error::other("请求体模板占位符无效"));
        }
        let Some(end) = tail.find('}') else {
            return Err(io::Error::other("请求体模板占位符无效"));
        };
        let key = &tail[1..end];
        let value = if let Some(setting) = key.strip_prefix("settings.") {
            settings.get(setting).cloned().unwrap_or_default()
        } else if let Some(time) = key.strip_prefix("time.") {
            super::source_request::time_value(time, now).unwrap_or_default()
        } else if let Some(field) = key.strip_prefix("form.") {
            let value = form.get(field).cloned().unwrap_or_default();
            if value.len() > FIELD_LIMIT {
                return Err(io::Error::other("输入内容过长"));
            }
            value
        } else {
            return Err(io::Error::other("请求体模板占位符无效"));
        };
        if out.len() + value.len() > BODY_LIMIT {
            return Err(io::Error::other("请求体模板展开后过长"));
        }
        out.push_str(&value);
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn valid_key(key: &str) -> bool {
    key.len() <= 40
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// 整串 URL 由设置项提供（形如 `{settings.gateway_url}`）。
/// 与 path/query 里的占位符不同，这里不做百分号编码：值本身就是完整地址。
pub(super) fn whole_url_setting(raw: &str) -> Option<&str> {
    let key = raw.strip_prefix("{settings.")?.strip_suffix('}')?;
    (valid_key(key) && !sensitive_setting(key)).then_some(key)
}

fn expand_url(raw: &str, settings: &Values, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
    if let Some(key) = whole_url_setting(raw) {
        return settings.get(key).cloned();
    }
    if raw.len() > 2048 {
        return None;
    }
    let split = raw.get(8..)?.find(['/', '?']).map_or(raw.len(), |i| i + 8);
    let (authority, tail) = raw.split_at(split);
    if authority.contains(['{', '}']) || tail.contains('#') {
        return None;
    }
    let mut url = String::from(authority);
    let mut remaining = tail;
    while let Some(i) = remaining.find(['{', '}']) {
        let (literal, placeholder) = remaining.split_at(i);
        url.push_str(literal);
        let (key, rest) = placeholder.strip_prefix('{')?.split_once('}')?;
        let time;
        let value = if let Some(setting) = key.strip_prefix("settings.") {
            settings.get(setting)?.as_str()
        } else {
            time = super::source_request::time_value(key.strip_prefix("time.")?, now)?;
            &time
        };
        // 每个模板值只占用一个路径段或查询参数值。
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~') {
                url.push(char::from(byte));
            } else {
                use std::fmt::Write;
                write!(url, "%{byte:02X}").ok()?;
            }
        }
        remaining = rest;
    }
    url.push_str(remaining);
    if url[split..].split('?').next()?.split('/').any(|segment| {
        ["%2E", ".%2E", "%2E.", "%2E%2E"].iter().any(|dot| segment.eq_ignore_ascii_case(dot))
    }) {
        return None;
    }
    Some(url)
}

#[derive(Clone, Default)]
pub(super) struct FetchState {
    attempts: BTreeMap<String, Attempt>,
    exchanges: BTreeMap<String, ExchangeCache>,
    pub(super) last_success: Option<chrono::DateTime<chrono::Local>>,
}

#[derive(Clone, Default)]
struct ExchangeCache {
    secret_id: Option<[u8; 32]>,
    token: Option<CachedToken>,
    retry_at: Option<Instant>,
}

#[derive(Clone)]
struct CachedToken {
    value: String,
    renew_at: Instant,
    expires_at: Instant,
}

impl ExchangeCache {
    fn unexpired(&self, now: Instant) -> bool {
        self.token.as_ref().is_some_and(|token| now < token.expires_at)
    }

    fn token(
        &mut self,
        secret: &str,
        now: Instant,
        issue: impl FnOnce() -> io::Result<(String, Duration)>,
    ) -> io::Result<&str> {
        let mut secret_id = [0; 32];
        secret_id.copy_from_slice(digest(&SHA256, secret.as_bytes()).as_ref());
        if self.secret_id != Some(secret_id) {
            *self = Self { secret_id: Some(secret_id), ..Default::default() };
        }
        let needs_token = self.token.as_ref().is_none_or(|token| now >= token.renew_at);
        if needs_token && self.retry_at.is_none_or(|retry_at| now >= retry_at) {
            match issue() {
                Ok((value, ttl)) => {
                    let expires_at = now + ttl;
                    self.token = Some(CachedToken {
                        value,
                        renew_at: expires_at - (ttl / 10).min(EXCHANGE_RETRY),
                        expires_at,
                    });
                    self.retry_at = None;
                }
                Err(error) => {
                    self.retry_at = Some(now + EXCHANGE_RETRY);
                    if !self.unexpired(now) {
                        return Err(error);
                    }
                }
            }
        }
        self.token.as_ref().filter(|token| now < token.expires_at)
            .map(|token| token.value.as_str())
            .ok_or_else(|| io::Error::other("暂时无法换取有效凭据"))
    }
}

#[derive(Clone)]
struct Attempt {
    failures: u32,
    started: Instant,
    due: Instant,
    state: SourceInput,
}

impl FetchState {
    pub(super) fn failures(&self) -> impl Iterator<Item = (&str, SourceFailure)> + '_ {
        self.attempts.iter().filter_map(|(key, attempt)| match attempt.state {
            SourceInput::OfflineWithReason { reason } => Some((key.as_str(), reason)),
            _ => None,
        })
    }

    pub(super) fn invalidate_credentials<'a>(&mut self, network: &Network, slots: impl Iterator<Item = &'a str>) {
        for slot in slots {
            self.exchanges.remove(slot);
            match &network.sources {
                Some(sources) => {
                    for source in sources {
                        if source.credential.as_deref().unwrap_or_default() == slot {
                            self.attempts.remove(&source.key);
                        }
                    }
                }
                None => { self.attempts.remove(""); }
            }
        }
        if !self.attempts.values().any(|attempt| attempt.state.ready()) {
            self.last_success = None;
        }
    }

    fn read_sources(
        &mut self,
        sources: &[NetworkSource],
        mut now: impl FnMut() -> Instant,
        interval: Duration,
        protected: &[&str],
        mut read: impl FnMut(&NetworkSource, &mut ExchangeCache) -> io::Result<Option<String>>,
    ) -> SourceInput {
        let mut pending = Vec::with_capacity(sources.len());
        for source in sources {
            let started = now();
            let due = self.attempts.get(&source.key).is_none_or(|attempt| attempt.due <= started);
            let slot = source.credential.as_deref().unwrap_or_default();
            let result = due.then(|| read(source, self.exchanges.entry(slot.into()).or_default()));
            pending.push((&source.key, started, result));
        }
        // 同批后读的来源也可能换到令牌，全部取数结束后再检查将要交给脚本的正文。
        let tokens: Vec<_> = self.exchanges.values().filter_map(|cache| Some(cache.token.as_ref()?.value.clone())).collect();
        let mut results = BTreeMap::new();
        for (key, started, result) in pending {
            let fresh = result.is_some();
            let mut state = result.map_or_else(|| self.attempts[key].state.clone(), read_state);
            let echo = matches!(&state, SourceInput::Ready { text } if protected.iter().copied()
                .chain(tokens.iter().map(String::as_str)).any(|secret| contains_secret(text, secret)));
            if echo {
                state = SourceInput::Offline;
            }
            if fresh || echo {
                self.record(key, started, interval, state.clone());
            }
            results.insert(key.clone(), state);
        }
        SourceInput::Multiple(results)
    }

    fn read(
        &mut self,
        key: &str,
        now: Instant,
        interval: Duration,
        read: impl FnOnce(&mut ExchangeCache) -> io::Result<Option<String>>,
    ) -> SourceInput {
        if let Some(previous) = self.attempts.get(key).filter(|attempt| attempt.due > now) {
            return previous.state.clone();
        }
        let value = read_state(read(self.exchanges.entry(String::new()).or_default()));
        self.record(key, now, interval, value.clone());
        value
    }

    fn record(&mut self, key: &str, now: Instant, interval: Duration, state: SourceInput) {
        let failures = if state.ready() {
            self.last_success = Some(chrono::Local::now());
            0
        } else {
            self.attempts.get(key).map_or(1, |old| (old.failures + 1).min(4))
        };
        let due = now + retry_delay(interval, failures);
        self.attempts.insert(key.into(), Attempt { failures, started: now, due, state });
    }

    #[cfg(test)]
    pub(super) fn seed_ready_for_test(&mut self, key: &str, now: Instant, interval: Duration, text: &str) {
        self.record(key, now, interval, SourceInput::Ready { text: text.into() });
    }

    pub(super) fn set_interval(&mut self, interval: Duration) {
        for attempt in self.attempts.values_mut() {
            attempt.due = attempt.started + retry_delay(interval, attempt.failures);
        }
    }

    pub(super) fn retry_cold_after_save(&mut self, now: Instant, minimum: Duration) {
        if self.last_success.is_some() {
            return;
        }
        for attempt in self.attempts.values_mut() {
            // 冷缓存的首次失败允许提前重试一次，失败计数继续参与原退避。
            if attempt.failures == 1 && now >= attempt.started + minimum {
                attempt.due = attempt.due.min(now);
            }
        }
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        self.attempts.values().map(|attempt| attempt.due).min()
    }
}

fn read_state(result: io::Result<Option<String>>) -> SourceInput {
    match result {
        Ok(Some(text)) => SourceInput::Ready { text },
        Ok(None) => SourceInput::Unconfigured,
        Err(error) => {
            let reason = error.get_ref().and_then(|cause| cause.downcast_ref::<SourceFailure>()).copied()
                .or_else(|| (error.kind() == io::ErrorKind::TimedOut).then_some(SourceFailure::Timeout));
            reason.map_or(SourceInput::Offline, |reason| SourceInput::OfflineWithReason { reason })
        }
    }
}

fn retry_delay(interval: Duration, failures: u32) -> Duration {
    (interval * (1 << failures.saturating_sub(1))).min(interval.max(Duration::from_secs(1800)))
}

impl Credential {
    fn valid(&self) -> bool {
        !self.label.trim().is_empty()
            && self.label.chars().count() <= 80
            && !self.label.chars().any(char::is_control)
            && (1..=64).contains(&self.header.len())
            && self
                .header
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&byte))
            && ![
                "Host",
                "Connection",
                "Content-Length",
                "Transfer-Encoding",
                "TE",
                "Upgrade",
                "Trailer",
                "Expect",
                "Accept-Encoding",
                "Proxy-Authorization",
                "Proxy-Connection",
            ]
            .iter()
            .any(|name| self.header.eq_ignore_ascii_case(name))
            && self.prefix.as_ref().is_none_or(|prefix| {
                prefix.len() <= 80 && prefix.bytes().all(|b| matches!(b, b' '..=b'~'))
            })
    }

    pub(super) fn header_value(&self, secret: &str) -> io::Result<String> {
        validate_secret(secret)?;
        Ok(format!(
            "{}{secret}",
            self.prefix.as_deref().unwrap_or_default()
        ))
    }

    pub(super) fn exchange_url(&self) -> Option<&str> {
        self.exchange.as_ref().map(|exchange| exchange.url.as_str())
    }
}

fn validate_secret(secret: &str) -> io::Result<()> {
    if !(1..=2048).contains(&secret.len())
        || secret.trim() != secret
        || !secret.bytes().all(|b| matches!(b, b' '..=b'~'))
    {
        return Err(io::Error::other("密钥须为 1–2048 个可打印 ASCII 字符"));
    }
    Ok(())
}

impl Exchange {
    fn address(&self, hosts: &[String]) -> Option<Url> {
        if self.url.contains(['{', '}']) || self.url.contains("$raw") {
            return None;
        }
        allowed_url(&self.url, hosts).filter(|url| url.query().is_none())
    }

    fn valid(&self, hosts: &[String]) -> bool {
        self.address(hosts).is_some() && (1..=8).contains(&self.body.len())
            && self.body.iter().all(|(key, value)| {
                valid_exchange_key(key) && value.len() <= 256 && !value.chars().any(char::is_control)
            })
            && self.body.values().filter(|value| value.as_str() == "$raw").count() == 1
            && self.token_path != self.expires_in_path
            && [&self.token_path, &self.expires_in_path].into_iter().all(|path| {
                path.split('.').count() <= 8 && path.split('.').all(valid_exchange_key)
            })
    }

    fn body(&self, raw: &str) -> io::Result<String> {
        let fields: BTreeMap<_, _> = self.body.iter().map(|(key, value)| {
            (key.as_str(), if value == "$raw" { raw } else { value.as_str() })
        }).collect();
        serde_json::to_string(&fields).map_err(|_| io::Error::other("无法构建凭据换取请求"))
    }

    fn token(&self, body: &str) -> io::Result<(String, Duration)> {
        let invalid = || io::Error::other("凭据换取响应缺少有效令牌或有效期");
        let payload: Value = serde_json::from_str(body).map_err(|_| invalid())?;
        let field = |path: &str| path.split('.').try_fold(&payload, |value, key| value.as_object()?.get(key));
        let token = field(&self.token_path).and_then(Value::as_str)
            .filter(|token| validate_secret(token).is_ok()).ok_or_else(invalid)?;
        let ttl = field(&self.expires_in_path).and_then(Value::as_u64)
            .filter(|ttl| (1..=EXCHANGE_TTL_MAX).contains(ttl)).ok_or_else(invalid)?;
        Ok((token.into(), Duration::from_secs(ttl)))
    }

    fn read(&self, hosts: &[String], raw: &str, deadline: Instant, cancelled: &AtomicBool) -> io::Result<(String, Duration)> {
        check_cancelled(cancelled)?;
        let url = self.address(hosts).ok_or_else(|| io::Error::other(ADDRESS_ERROR))?;
        let body = self.body(raw)?;
        let remaining = request_budget(deadline)?;
        let agent = https_agent(deadline, false);
        let response = agent.post(url.as_str()).timeout(remaining)
            .set("Accept", "application/json")
            .set("Content-Type", "application/json")
            .set("Accept-Encoding", "identity")
            .send_string(&body).map_err(|_| io::Error::other("HTTPS 凭据换取失败"))?;
        if !(200..300).contains(&response.status()) {
            return Err(io::Error::other("换取地址未直接返回令牌"));
        }
        self.token(&read_text(response.into_reader(), cancelled, EXCHANGE_LIMIT)?)
    }
}

fn valid_exchange_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    key.len() <= 40 && bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(super) fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && !host.to_ascii_lowercase().ends_with(".localhost")
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(Host::parse(host), Ok(Host::Domain(domain)) if domain.eq_ignore_ascii_case(host))
}

fn allowed_url(raw: &str, hosts: &[String]) -> Option<Url> {
    let url = https_url(raw)?;
    hosts.iter().any(|allowed| url.host_str().is_some_and(|host| host.eq_ignore_ascii_case(allowed))).then_some(url)
}

fn https_url(raw: &str) -> Option<Url> {
    if raw.len() > 2048
        || raw.chars().any(|c| c.is_control() || c == '\\')
        || !raw.get(..8)?.eq_ignore_ascii_case("https://")
        || raw[8..]
            .split(['/', '?', '#'])
            .next()
            .is_none_or(|authority| authority.is_empty() || authority.contains('@'))
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let Host::Domain(host) = url.host()? else {
        return None;
    };
    (url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none()
        && valid_host(host))
    .then_some(url)
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(
            || {
                let [a, b, ..] = ip.segments();
                // 仅接受全球单播地址，排除 Teredo、6to4 及文档地址。
                (0x2000..=0x3fff).contains(&a)
                    && !matches!((a, b), (0x2001, 0 | 0xdb8) | (0x2002 | 0x3fff, _))
            },
            public_v4,
        ),
    }
}

fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

fn approved_addresses(addresses: Vec<SocketAddr>, private: Option<IpAddr>) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = private {
        let addresses = addresses.into_iter().filter(|addr| private_ip(ip) && addr.ip() == ip).collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS 域名未解析到已授权的内网地址"));
        }
        return Ok(addresses);
    }
    public_addresses(addresses.into_iter())
}

fn public_addresses(addresses: impl Iterator<Item = SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    let addresses: Vec<_> = addresses.filter(|addr| public_ip(addr.ip())).collect();
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS 域名未解析到公网地址"));
    }
    Ok(addresses)
}

fn resolve_https(address: &str, deadline: Instant, gold: bool, private: Option<IpAddr>) -> io::Result<Vec<SocketAddr>> {
    // 系统 DNS 是同步调用。最多保留一个查询线程，请求超时后立即结束等待。
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other(ADDRESS_ERROR))?;
    if port != "443" || !valid_host(host) {
        return Err(io::Error::other(ADDRESS_ERROR));
    }
    let target = format!("{host}.:443");
    if RESOLVING.swap(true, Ordering::AcqRel) {
        return Err(io::Error::other("系统 DNS 正在查询"));
    }
    let (send, receive) = mpsc::sync_channel(1);
    if let Err(error) = std::thread::Builder::new()
        .name("daozai-plugin-dns".into())
        .spawn(move || {
            let addresses = target.to_socket_addrs().map(|items| items.collect::<Vec<_>>());
            RESOLVING.store(false, Ordering::Release);
            let _ = send.send(addresses);
        })
    {
        RESOLVING.store(false, Ordering::Release);
        return Err(error);
    }
    let addresses = receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS 域名解析超时"))??;
    if private.is_none() && gold && host == "xaus.com" && !addresses.iter().any(|addr| public_ip(addr.ip()))
        && addresses.iter().any(|addr| matches!(addr.ip(), IpAddr::V4(ip)
            if matches!(ip.octets(), [198, 18 | 19, _, _])))
    {
        // 代理的虚拟地址无法通过公网校验。官方固定报价源可改查真实公网地址。
        let remaining = deadline.saturating_duration_since(Instant::now());
        let response = ureq::AgentBuilder::new().try_proxy_from_env(false).redirects(0).build()
            .get("https://1.1.1.1/dns-query?name=xaus.com&type=A")
            .timeout(remaining).set("Accept", "application/dns-json")
            .call().map_err(|_| io::Error::other("无法查询金价源公网地址"))?;
        if response.status() != 200 {
            return Err(io::Error::other("无法查询金价源公网地址"));
        }
        return gold_dns_answers(response.into_reader());
    }
    approved_addresses(addresses, private)
}

fn gold_dns_answers(reader: impl Read) -> io::Result<Vec<SocketAddr>> {
    let reply: serde_json::Value = serde_json::from_reader(reader.take(4096))?;
    let answers = reply.get("Answer").and_then(serde_json::Value::as_array)
        .filter(|_| reply["Status"].as_u64() == Some(0))
        .ok_or_else(|| io::Error::other("无法查询金价源公网地址"))?;
    public_addresses(answers.iter().filter_map(|answer| {
        if answer["type"].as_u64() != Some(1) { return None; }
        let ip: Ipv4Addr = answer["data"].as_str()?.parse().ok()?;
        Some(SocketAddr::new(ip.into(), 443))
    }))
}

fn response_text(response: ureq::Response, cancelled: &AtomicBool) -> io::Result<String> {
    if !(200..300).contains(&response.status()) {
        return Err(io::Error::other(SourceFailure::HttpStatus(response.status())));
    }
    read_text(response.into_reader(), cancelled, LIMIT)
}

pub(super) fn secret_key(plugin_id: &str, slot: &str) -> String {
    if slot.is_empty() { plugin_id.to_owned() } else { format!("{plugin_id}:{slot}") }
}

fn keyring_entry(id: &str) -> io::Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, id).map_err(|_| io::Error::other("无法访问 Windows 凭据管理器"))
}

pub(super) fn load_secret(id: &str) -> io::Result<Option<String>> {
    match keyring_entry(id)?.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(io::Error::other("无法读取数据源密钥")),
    }
}

pub(super) fn save_secret(id: &str, secret: &str) -> io::Result<()> {
    keyring_entry(id)?
        .set_password(secret)
        .map_err(|_| io::Error::other("无法保存数据源密钥"))
}

pub(super) fn delete_secret(id: &str) -> io::Result<()> {
    match keyring_entry(id)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(io::Error::other("无法删除数据源密钥")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_https_requires_the_exact_user_approved_dns_result() {
        let network: Network = serde_json::from_value(serde_json::json!({
            "hosts":["gateway.example.test"], "allowPrivate":true,
        })).unwrap();
        let url = "https://gateway.example.test/v1/usage";
        assert!(network.valid(&Values::new()));
        assert!(matches!(network.grant(url).unwrap(), SourceGrant::Https { .. }));
        let grant = network.private_grant(url, "10.20.0.8").unwrap();
        assert!(network.accepts(&grant));
        for rejected in ["8.8.8.8", "127.0.0.1", "::1", "169.254.169.254", "fe80::1", "::ffff:10.20.0.8"] {
            assert!(network.private_grant(url, rejected).is_err(), "{rejected}");
        }
        assert!(network.private_grant("https://another.example.test/v1/usage", "10.20.0.8").is_err());
        let pinned = "10.20.0.8:443".parse::<SocketAddr>().unwrap();
        let other = "10.20.0.9:443".parse::<SocketAddr>().unwrap();
        let public = "8.8.8.8:443".parse::<SocketAddr>().unwrap();
        assert_eq!(approved_addresses(vec![other, pinned, public], Some(pinned.ip())).unwrap(), [pinned]);
        assert!(approved_addresses(vec![other, public], Some(pinned.ip())).is_err());
        assert_eq!(approved_addresses(vec![other, pinned, public], None).unwrap(), [public]);
    }

    #[test]
    fn https_post_credentials_are_pinned_to_the_exact_endpoint() {
        let network: Network = serde_json::from_value(serde_json::json!({"userUrl":true,"userPost":true})).unwrap();
        assert!(network.valid(&Values::new()));
        let url = "https://api.example.test/v1/translate";
        let grant = network.grant(url).unwrap();
        assert!(matches!(grant, SourceGrant::HttpsPost { .. }));
        assert!(network.same_user_destination(Some(&grant), url));
        assert!(!network.same_user_destination(Some(&grant), "https://api.example.test/v1/other"));
        assert!(!network.accepts(&SourceGrant::Https { url: url.into() }));
        assert!(network.private_grant(url, "10.20.0.8").is_err());
    }

    #[test]
    fn gold_dns_answers_accept_only_public_ipv4_records() {
        let json = br#"{"Status":0,"Answer":[{"type":1,"data":"198.18.2.124"},
            {"type":1,"data":"127.0.0.1"},{"type":1,"data":"98.84.224.111"},
            {"type":5,"data":"18.208.88.157"}]}"#;
        assert_eq!(gold_dns_answers(&json[..]).unwrap(),
            ["98.84.224.111:443".parse::<SocketAddr>().unwrap()]);
        assert!(gold_dns_answers(&br#"{"Status":3,"Answer":[]}"#[..]).is_err());
    }

    #[test]
    fn domains_and_addresses_must_match_the_https_grant() {
        let hosts = vec!["example.com".to_owned()];
        for host in [
            "*",
            "*.example.com",
            "127.0.0.1",
            "[::1]",
            "127.1",
            "localhost",
            "api.localhost",
            "example.com:443",
            "example.com.",
        ] {
            assert!(!valid_host(host), "{host}");
        }
        assert!(valid_host("API.Example.com"));
        for raw in [
            "http://example.com",
            "https://example.net",
            "https://sub.example.com",
            "https://127.0.0.1",
            "https://user:secret@example.com",
            "https://@example.com",
            "https://example.com:444",
            "https://example.com/#part",
            "https:///example.com",
            "https://example.com.evil.net",
        ] {
            assert!(allowed_url(raw, &hosts).is_none(), "{raw}");
        }
        assert_eq!(
            allowed_url("https://EXAMPLE.COM:443/path?arg=1", &hosts)
                .unwrap()
                .as_str(),
            "https://example.com/path?arg=1"
        );
    }

    #[test]
    fn user_https_source_requires_a_user_grant_and_pins_credential_reuse_to_the_same_origin() {
        use serde_json::json;

        let network: Network = serde_json::from_value(json!({
            "userUrl": true, "credential": {"label":"接口密钥","header":"Authorization","prefix":"Bearer "}
        })).unwrap();
        assert!(network.valid(&Values::new()));
        assert!(!network.only_hosts());
        let grant = network.grant("https://one.example.com/v1/usage").unwrap();
        assert!(network.accepts(&grant));
        assert!(network.address("https://one.example.com/v1/usage").is_err(),
            "用户的数据源授权不能变成插件的外部链接白名单");
        assert!(network.same_user_destination(Some(&grant), "https://ONE.example.com:443/other"));
        assert!(!network.same_user_destination(Some(&grant), "https://two.example.com/other"));
        for rejected in ["http://one.example.com", "https://127.0.0.1", "https://one.example.com:8443",
            "https://secret@one.example.com", "https://api.localhost"] {
            assert!(network.grant(rejected).is_err(), "{rejected}");
        }
        for extra in [
            json!({"hosts":["one.example.com"]}),
            json!({"url":"https://one.example.com/v1"}),
            json!({"sources":[{"key":"usage","url":"https://one.example.com/v1"}]}),
        ] {
            let mut bad = json!({"userUrl":true});
            bad.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let bad: Network = serde_json::from_value(bad).unwrap();
            assert!(!bad.valid(&Values::new()));
        }
    }

    #[test]
    fn https_failures_report_a_safe_reason_without_the_response_body() {
        let response = ureq::Response::new(403, "Forbidden", "不应交给插件的响应正文").unwrap();
        let result = read_state(Err(fetch_error(ureq::Error::Status(403, response))));
        assert_eq!(serde_json::to_value(result).unwrap(), serde_json::json!({
            "status":"offline", "reason":{"kind":"http_status","code":403}
        }));
        let timeout = read_state(Err(io::Error::new(io::ErrorKind::TimedOut, "自定义超时详情")));
        assert_eq!(serde_json::to_value(timeout).unwrap(), serde_json::json!({
            "status":"offline", "reason":{"kind":"timeout"}
        }));
    }

    #[test]
    fn report_templates_share_utc_boundaries_and_encode_timestamps() {
        let now = chrono::DateTime::parse_from_rfc3339("2024-03-01T01:02:03+03:00").unwrap().to_utc();
        let settings = Values::new();
        let raw = "https://example.com/{time.dayStartUnix}/{time.monthStartUnix}?start={time.monthStartIso}&day={time.dayStartIso}&end={time.nowIso}&unix={time.nowUnix}";
        assert_eq!(expand_url(raw, &settings, now).unwrap(), format!(
            "https://example.com/1709164800/1706745600?start=2024-02-01T00%3A00%3A00Z&day=2024-02-29T00%3A00%3A00Z&end=2024-02-29T22%3A02%3A03Z&unix={}", now.timestamp()));
        for invalid in ["https://{time.nowUnix}/x", "https://example.com/{time.unknown}", "https://example.com/{time.nowIso"] {
            assert!(expand_url(invalid, &settings, now).is_none());
        }
    }

    #[test]
    fn templates_encode_settings_and_keep_authority_fixed() {
        let network: Network = serde_json::from_value(serde_json::json!({
            "hosts": ["example.com"],
            "sources": [{"key": "sample", "url": "https://example.com/path/{settings.value}?arg={settings.value}"}]
        })).unwrap();
        let settings = Values::from([("value".into(), "中文 /?#+@&=x".into())]);
        assert!(network.valid(&settings));
        let encoded = "%E4%B8%AD%E6%96%87%20%2F%3F%23%2B%40%26%3Dx";
        let template = &network.sources.as_ref().unwrap()[0].url;
        assert_eq!(
            network.expand(template, &settings).unwrap().as_str(),
            format!("https://example.com/path/{encoded}?arg={encoded}"),
        );
        for raw in [
            "http://example.com/{settings.value}",
            "https://127.0.0.1/{settings.value}",
            "https://example.net/{settings.value}",
            "https://user:secret@example.com/{settings.value}",
            "https://example.com:444/{settings.value}",
            "https://{settings.value}.example.com/path",
            "https://example.com/?arg={settings.missing}",
        ] {
            assert!(network.expand(raw, &settings).is_err(), "{raw}");
        }
        let grant = network.grant("").unwrap();
        assert!(network.accepts(&grant));
        let mut updated = network.clone();
        updated.sources.as_mut().unwrap()[0].url.push_str("&after=1");
        assert!(!updated.accepts(&grant));
        assert!(!updated.same_authorization(&network));
        let mut malformed = network.clone();
        let duplicate = malformed.sources.as_ref().unwrap()[0].clone();
        malformed.sources.as_mut().unwrap().push(duplicate);
        assert!(!malformed.valid(&settings));
        malformed = network.clone();
        malformed.sources = Some(Vec::new());
        assert!(!malformed.valid(&settings));
        let dot = Values::from([("value".into(), "..".into())]);
        assert!(network.expand(template, &dot).is_err());
    }

    #[test]
    fn named_credentials_bind_per_source_and_preserve_legacy_grants() {
        let fixture = serde_json::json!({
            "hosts": ["example.com"],
            "credentials": [
                {"id":"apiKey","label":"接口密钥","header":"Authorization"},
                {"id":"webToken","label":"用量令牌","header":"Authorization","prefix":"Bearer "}
            ],
            "sources": [
                {"key":"balance","url":"https://example.com/balance","credential":"apiKey"},
                {"key":"usage","url":"https://example.com/usage","credential":"webToken"},
                {"key":"public","url":"https://example.com/public"}
            ]
        });
        let parse = |value: &Value| serde_json::from_value::<Network>(value.clone()).unwrap();
        let network = parse(&fixture);
        assert!(network.valid(&Values::new()));
        let sources = network.sources.as_ref().unwrap();
        let config = |index| network.credential_for(Some(&sources[index]));
        assert_eq!(config(0).unwrap().id.as_deref(), Some("apiKey"));
        assert_eq!(config(1).unwrap().header_value("example").unwrap(), "Bearer example");
        assert!(config(2).is_none());
        assert_ne!(secret_key("demo.quota", "apiKey"), secret_key("demo.quota", "webToken"));
        assert_ne!(secret_key("demo.quota", "apiKey"), secret_key("demo.other", "apiKey"));
        assert_eq!(secret_key("demo.quota", ""), "demo.quota");

        let mut shared = fixture.clone();
        shared["sources"][2]["credential"] = "apiKey".into();
        assert!(parse(&shared).valid(&Values::new()));
        assert!(!parse(&shared).same_authorization(&network));

        for invalid in ["", "APIKEY", "9token", "web:token", "web token"] {
            let mut value = fixture.clone();
            value["credentials"][1]["id"] = invalid.into();
            value["sources"][1]["credential"] = invalid.into();
            assert!(!parse(&value).valid(&Values::new()), "{invalid}");
        }
        let mut unknown = fixture.clone();
        unknown["sources"][1]["credential"] = "missing".into();
        assert!(!parse(&unknown).valid(&Values::new()));
        let mut legacy = fixture;
        legacy["credential"] = serde_json::json!({"label":"旧密钥","header":"Authorization"});
        assert!(!parse(&legacy).valid(&Values::new()));
        legacy.as_object_mut().unwrap().remove("credentials");
        assert!(!parse(&legacy).valid(&Values::new()));
        for source in legacy["sources"].as_array_mut().unwrap() {
            source.as_object_mut().unwrap().remove("credential");
        }
        let legacy = parse(&legacy);
        assert!(legacy.valid(&Values::new()));
        for source in legacy.sources.as_ref().unwrap() {
            assert_eq!(legacy.credential_for(Some(source)).unwrap().label, "旧密钥");
        }
    }

    #[test]
    fn named_credentials_keep_exchange_and_read_state_independent() {
        let network: Network = serde_json::from_value(serde_json::json!({
            "hosts":["example.com"],
            "credentials":[
                {"id":"apiKey","label":"接口密钥","header":"Authorization"},
                {"id":"webToken","label":"用量令牌","header":"Authorization"}
            ],
            "sources":[
                {"key":"balance","url":"https://example.com/balance","credential":"apiKey"},
                {"key":"usage","url":"https://example.com/usage","credential":"webToken"},
                {"key":"other","url":"https://example.com/month","credential":"webToken"}
            ]
        })).unwrap();
        let sources = network.sources.as_ref().unwrap();
        let now = Instant::now();
        let interval = Duration::from_secs(60);
        let mut fetch = FetchState::default();
        let input = fetch.read_sources(sources, || now, interval, &[], |source, cache| {
            let token = cache.token("same-raw-fixture", now, || Ok((source.key.clone(), interval)))?;
            assert_eq!(token, if source.key == "balance" { "balance" } else { "usage" });
            Ok(Some("42".into()))
        });
        let SourceInput::Multiple(results) = input else { panic!() };
        for key in ["balance", "usage", "other"] {
            assert!(results[key].ready());
        }
        fetch.invalidate_credentials(&network, ["webToken"].into_iter());
        assert!(fetch.exchanges.contains_key("apiKey") && !fetch.exchanges.contains_key("webToken"));
        let input = fetch.read_sources(sources, || now, interval, &[], |source, _| {
            assert_ne!(source.key, "balance");
            Ok(None)
        });
        let SourceInput::Multiple(results) = input else { panic!() };
        assert!(matches!(&results["balance"], SourceInput::Ready { text } if text == "42"));
        assert!(matches!(results["usage"], SourceInput::Unconfigured));
        assert!(matches!(results["other"], SourceInput::Unconfigured));
    }

    #[test]
    fn peer_raw_secrets_and_tokens_issued_later_are_withheld() {
        let sources = [
            NetworkSource { key: "public".into(), ..Default::default() },
            NetworkSource { key: "balance".into(), credential: Some("apiKey".into()), ..Default::default() },
            NetworkSource { key: "usage".into(), credential: Some("webToken".into()), ..Default::default() },
        ];
        let now = Instant::now();
        let interval = Duration::from_secs(60);
        let mut fetch = FetchState::default();
        let input = fetch.read_sources(&sources, || now, interval, &["private-raw"], |source, cache| {
            match source.key.as_str() {
                "public" => Ok(Some("private-raw".into())),
                "balance" => Ok(Some("private-token".into())),
                _ => {
                    cache.token("private-raw", now, || Ok(("private-token".into(), interval)))?;
                    Ok(Some("42".into()))
                }
            }
        });
        let SourceInput::Multiple(results) = input else { panic!() };
        assert!(matches!(results["public"], SourceInput::Offline));
        assert!(matches!(results["balance"], SourceInput::Offline));
        assert!(matches!(fetch.attempts["balance"].state, SourceInput::Offline));
        assert!(results["usage"].ready());
    }

    #[test]
    fn network_sources_keep_independent_retry_budgets() {
        let sources = [
            NetworkSource { key: "gold".into(), ..Default::default() },
            NetworkSource { key: "fx".into(), ..Default::default() },
        ];
        let start = Instant::now();
        let interval = Duration::from_secs(60);
        let mut state = FetchState::default();
        let mut fx_reads = 0;
        for seconds in (0..=180).step_by(60) {
            let now = start + Duration::from_secs(seconds);
            let input = state.read_sources(&sources, || now, interval, &[], |source, _| {
                if source.key == "fx" {
                    fx_reads += 1;
                    if seconds < 180 {
                        return Err(io::Error::other("fixture"));
                    }
                }
                Ok(Some("ready".into()))
            });
            let SourceInput::Multiple(results) = input else { panic!() };
            assert!(results["gold"].ready());
            assert_eq!(results["fx"].ready(), seconds == 180);
        }
        assert_eq!(fx_reads, 3);
        assert_eq!(state.next_due(), Some(start + Duration::from_secs(240)));
        assert!(state.last_success.is_some());
    }

    #[test]
    fn later_sources_keep_their_own_minimum_interval() {
        let sources = [
            NetworkSource { key: "gold".into(), ..Default::default() },
            NetworkSource { key: "fx".into(), ..Default::default() },
        ];
        let start = Instant::now();
        let interval = Duration::from_secs(60);
        let clock = std::cell::Cell::new(start);
        let mut state = FetchState::default();

        state.read_sources(&sources, || clock.get(), interval, &[], |source, _| {
            if source.key == "gold" {
                clock.set(start + Duration::from_secs(10));
            }
            Ok(Some("ready".into()))
        });
        clock.set(start + interval);
        let mut queried = Vec::new();
        state.read_sources(&sources, || clock.get(), interval, &[], |source, _| {
            queried.push(source.key.clone());
            Ok(Some("ready".into()))
        });
        assert_eq!(queried, ["gold"]);
        assert_eq!(state.next_due(), Some(start + Duration::from_secs(70)));
    }

    #[test]
    fn retry_progression_resets_and_caps() {
        let start = Instant::now();
        let interval = Duration::from_secs(300);
        let mut state = FetchState::default();
        let mut time = start;
        for expected in [300, 600, 1200, 1800, 1800] {
            state.record("gold", time, interval, SourceInput::Offline);
            time += Duration::from_secs(expected);
            assert_eq!(state.next_due(), Some(time));
        }
        state.record("gold", time, interval, SourceInput::Ready { text: "ready".into() });
        time += interval;
        assert_eq!(state.next_due(), Some(time));
        state.record("gold", time, interval, SourceInput::Offline);
        assert_eq!(state.next_due(), Some(time + interval));
    }

    #[test]
    fn saving_retries_a_cold_source_once_after_its_own_minimum() {
        let start = Instant::now();
        let minimum = Duration::from_secs(60);
        let interval = Duration::from_secs(300);
        let mut state = FetchState::default();
        state.record("usd", start, interval, SourceInput::Offline);
        state.record("cny", start + Duration::from_secs(10), interval, SourceInput::Offline);

        state.retry_cold_after_save(start + Duration::from_secs(59), minimum);
        assert_eq!(state.next_due(), Some(start + interval));

        let saved = start + Duration::from_secs(65);
        state.retry_cold_after_save(saved, minimum);
        assert_eq!(state.next_due(), Some(saved));
        assert!(matches!(state.read("usd", saved, interval, |_| Err(io::Error::other("fixture"))), SourceInput::Offline));
        state.read("cny", saved, interval, |_| panic!("人民币来源尚未达到最小间隔"));
        assert_eq!(state.attempts["usd"].due, saved + interval * 2);

        let later = start + Duration::from_secs(75);
        state.retry_cold_after_save(later, minimum);
        assert_eq!(state.attempts["usd"].due, saved + interval * 2);
        assert_eq!(state.next_due(), Some(later));

        let mut warm = FetchState::default();
        warm.record("usd", start, interval, SourceInput::Ready { text: "ready".into() });
        warm.record("cny", start, interval, SourceInput::Offline);
        warm.retry_cold_after_save(later, minimum);
        assert_eq!(warm.next_due(), Some(start + interval));
    }

    #[test]
    fn resolver_uses_only_public_addresses() {
        let blocked = [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.2",
            "172.31.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
        ];
        let make = |s: &str| SocketAddr::new(s.parse().unwrap(), 443);
        assert!(public_addresses(blocked.map(make).into_iter()).is_err());
        let public = ["8.8.8.8", "2001:4860:4860::8888"].map(make);
        let all = blocked.map(make).into_iter().chain(public);
        assert_eq!(public_addresses(all).unwrap(), public);
    }

    #[test]
    fn redirects_oversize_and_invalid_text_are_rejected() {
        let cancelled = AtomicBool::new(false);
        let redirect = ureq::Response::new(302, "Found", "redirect").unwrap();
        assert!(response_text(redirect, &cancelled).is_err());
        let body = "a".repeat(LIMIT as usize);
        let response = ureq::Response::new(200, "OK", &body).unwrap();
        assert_eq!(response_text(response, &cancelled).unwrap(), body);
        let body = "a".repeat(LIMIT as usize + 1);
        let response = ureq::Response::new(200, "OK", &body).unwrap();
        assert!(response_text(response, &cancelled).is_err());
        assert!(read_text(&[0xff][..], &cancelled, LIMIT).is_err());
    }

    #[test]
    fn credential_headers_are_validated_and_redacted() {
        let mut config = Credential {
            id: None,
            label: "密钥".into(),
            header: "X-Service-Key".into(),
            prefix: Some("Bearer ".into()),
            exchange: None,
        };
        assert!(config.valid());
        assert!(config.header_value("abc\r\nHost: other.example").is_err());
        let header = config.header_value("example-private-value").unwrap();
        let request = ureq::get("https://example.com").set_sensitive(&config.header, &header);
        assert_eq!(request.header(&config.header), Some(header.as_str()));
        let debug = format!("{request:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("example-private-value"));
        config.header = "hOsT".into();
        assert!(!config.valid());
    }

    fn exchange_fixture() -> Value {
        serde_json::json!({
            "hosts": ["openapi.wps.cn", "account.wps.cn"],
            "url": "https://openapi.wps.cn/v7/calendars",
            "credential": {
                "label": "API 密钥", "header": "Authorization", "prefix": "Bearer ",
                "exchange": {
                    "url": "https://account.wps.cn/api/authorization/agent/v1/token",
                    "method": "POST",
                    "body": {"grant_type": "api_key", "api_key": "$raw"},
                    "token_path": "data.access_token", "expires_in_path": "data.expires_in"
                }
            }
        })
    }

    #[test]
    fn exchange_validates_destination_fields_and_secret_placement() {
        let network: Network = serde_json::from_value(exchange_fixture()).unwrap();
        assert!(network.valid(&Values::new()));
        let credential = network.credential.as_ref().unwrap();
        let exchange = credential.exchange.as_ref().unwrap();
        let raw = "apik:synthetic-\"quoted\"";
        let body: Value = serde_json::from_str(&exchange.body(raw).unwrap()).unwrap();
        assert_eq!(body, serde_json::json!({"grant_type": "api_key", "api_key": raw}));

        for (key, value) in [
            ("url", serde_json::json!("http://account.wps.cn/token")),
            ("url", serde_json::json!("https://another.example/token")),
            ("url", serde_json::json!("https://account.wps.cn/token?secret=$raw")),
            ("url", serde_json::json!("https://account.wps.cn/token?constant=1")),
            ("url", serde_json::json!("https://account.wps.cn/{settings.key}")),
            ("method", serde_json::json!("GET")),
            ("body", serde_json::json!({"key": "$raw", "duplicate": "$raw"})),
            ("body", serde_json::json!({"key": "prefix-$raw"})),
            ("body", serde_json::json!({"nested": {"key": "$raw"}})),
            ("body", serde_json::json!({"key.with.dot": "$raw"})),
            ("token_path", serde_json::json!("data..access_token")),
            ("token_path", serde_json::json!("data.expires_in")),
        ] {
            let mut invalid = exchange_fixture();
            invalid["credential"]["exchange"][key] = value;
            assert!(serde_json::from_value::<Network>(invalid).map_or(true, |network| !network.valid(&Values::new())), "{key}");
        }

        let mut changed = exchange_fixture();
        changed["credential"]["exchange"]["url"] = serde_json::json!("https://account.wps.cn/v2/token");
        let changed: Network = serde_json::from_value(changed).unwrap();
        assert!(changed.valid(&Values::new()));
        assert!(!changed.same_authorization(&network));
    }

    #[test]
    fn exchange_validates_response_expiry_and_redacts_both_credentials() {
        let network: Network = serde_json::from_value(exchange_fixture()).unwrap();
        let credential = network.credential.as_ref().unwrap();
        let exchange = credential.exchange.as_ref().unwrap();
        let payload = r#"{"result":"ok","data":{"access_token":"test.bearer.token","expires_in":43200}}"#;
        let (token, ttl) = exchange.token(payload).unwrap();
        assert_eq!(ttl, Duration::from_secs(12 * 3600));
        assert_eq!(credential.header_value(&token).unwrap(), "Bearer test.bearer.token");
        for invalid in [
            r#"{"data":{"access_token":"example","expires_in":0}}"#,
            r#"{"data":{"access_token":"example","expires_in":604801}}"#,
            r#"{"data":{"access_token":"example","expires_in":"43200"}}"#,
            r#"{"data":{"access_token":"bad\r\nheader","expires_in":100}}"#,
            r#"{"data":["example",100]}"#,
        ] {
            assert!(exchange.token(invalid).is_err(), "{invalid}");
        }
        assert!(contains_secret(r#"{"value":"apik:\u0066ixture"}"#, "apik:fixture"));
        assert!(contains_secret(r#"{"test.bearer\u002etoken":true}"#, &token));
        assert!(!contains_secret(r#"{"calendar":"demo"}"#, &token));
    }

    #[test]
    fn exchange_cache_renews_early_and_only_reuses_unexpired_tokens() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let issue = |value: &str| Ok((value.to_owned(), Duration::from_secs(100)));
        let skip = || panic!("不应再次换取");
        let mut cache = ExchangeCache::default();
        assert_eq!(cache.token("key-a", at(0), || issue("token-1")).unwrap(), "token-1");
        assert_eq!(cache.token("key-a", at(89), skip).unwrap(), "token-1");
        assert_eq!(cache.token("key-a", at(90), || Err(io::Error::other("模拟换取失败"))).unwrap(), "token-1");
        assert!(cache.token("key-a", at(100), skip).is_err());
        assert_eq!(cache.token("key-a", at(150), || issue("token-2")).unwrap(), "token-2");
        assert_eq!(cache.token("key-b", at(151), || issue("token-for-other-key")).unwrap(), "token-for-other-key");
        assert_eq!(ExchangeCache::default().token("key-b", at(151), || issue("token-for-other-plugin")).unwrap(), "token-for-other-plugin");
    }

    fn post_fixture() -> Value {
        serde_json::json!({
            "hosts": ["api.example.com"],
            "sources": [{
                "key": "translate",
                "url": "https://api.example.com/v1/chat/completions",
                "method": "POST",
                "trigger": "action",
                "onAction": "translate",
                "fields": ["text"],
                "body": {
                    "model": "{settings.model}",
                    "stream": false,
                    "messages": [
                        {"role": "user", "content": "翻成 {settings.target}：{form.text}"}
                    ]
                }
            }]
        })
    }

    fn parse_network(value: Value) -> Network {
        serde_json::from_value(value).unwrap()
    }

    fn with_source_field(field: &str, value: Value) -> Value {
        let mut fixture = post_fixture();
        fixture["sources"][0][field] = value;
        fixture
    }

    #[test]
    fn action_post_sources_validate_only_with_body_action_and_safe_placeholders() {
        let network = parse_network(post_fixture());
        assert!(network.valid(&Values::new()));
        assert!(network.has_action_source());
        let source = network.action_source("translate").unwrap();
        assert_eq!(source.key, "translate");
        assert!(network.action_source("other").is_none());

        let invalid_sources = [
            with_source_field("method", serde_json::json!("GET")),
            with_source_field("trigger", serde_json::json!("timer")),
            with_source_field("onAction", serde_json::json!("Bad Id")),
            with_source_field("fields", serde_json::json!([])),
            with_source_field("fields", serde_json::json!(["Bad Key"])),
            with_source_field("fields", serde_json::json!(["a", "b", "c", "d", "e", "f", "g", "h", "i"])),
            with_source_field("body", serde_json::json!({"x": "{settings.apikey}"})),
            with_source_field("body", serde_json::json!({"x": "{storage.text}"})),
            with_source_field("body", serde_json::json!({"x": "{input.text}"})),
            with_source_field("body", serde_json::json!({"x": "{form.other}"})),
            with_source_field("body", serde_json::json!({"x": "{settings.}"})),
            with_source_field("body", serde_json::json!({"x": "未闭合 {"})),
            with_source_field("body", serde_json::json!({"x": "多余 }"})),
            with_source_field("body", serde_json::json!({"a.b": "x"})),
        ];
        for fixture in invalid_sources {
            assert!(!parse_network(fixture).valid(&Values::new()));
        }
        let mut no_body = post_fixture();
        no_body["sources"][0].as_object_mut().unwrap().remove("body");
        assert!(!parse_network(no_body).valid(&Values::new()));
    }

    #[test]
    fn legacy_get_sources_reject_action_fields() {
        let mut fixture = post_fixture();
        fixture["sources"][0]["method"] = serde_json::json!("GET");
        fixture["sources"][0]["trigger"] = serde_json::json!("timer");
        fixture["sources"][0]["body"] = serde_json::json!({"x": "1"});
        assert!(!serde_json::from_value::<Network>(fixture.clone()).unwrap().valid(&Values::new()));
        fixture["sources"][0].as_object_mut().unwrap().remove("body");
        fixture["sources"][0].as_object_mut().unwrap().remove("onAction");
        fixture["sources"][0].as_object_mut().unwrap().remove("fields");
        assert!(serde_json::from_value::<Network>(fixture).unwrap().valid(&Values::new()));
    }

    #[test]
    fn body_templates_are_expanded_as_json_not_concatenated() {
        let now = chrono::DateTime::parse_from_rfc3339("2024-03-01T01:02:03+03:00").unwrap().to_utc();
        let settings = Values::from([
            ("model".into(), "demo-model".into()),
            ("target".into(), "英语".into()),
        ]);
        let form = Values::from([("text".into(), "他说 \"你好\"\n换行\\反斜杠".into())]);
        let template = serde_json::json!({
            "model": "{settings.model}",
            "time": "{time.nowIso}",
            "messages": [{"content": "翻成 {settings.target}：{form.text}"}]
        });
        let body = expand_body(&template, &settings, &form, now).unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["model"], "demo-model");
        assert_eq!(parsed["time"], "2024-02-29T22:02:03Z");
        assert_eq!(parsed["messages"][0]["content"], "翻成 英语：他说 \"你好\"\n换行\\反斜杠");

        let oversize = serde_json::json!({"x": "{form.text}"});
        let mut big = Values::new();
        big.insert("text".into(), "x".repeat(FIELD_LIMIT + 1));
        assert!(expand_body(&oversize, &settings, &big, now).is_err());
    }

    #[test]
    fn action_sources_skip_timed_reads_and_never_touch_fetch_attempts() {
        let network: Network = serde_json::from_value(post_fixture()).unwrap();
        let cancelled = AtomicBool::new(false);
        let interval = Duration::from_secs(60);
        let mut fetch = FetchState::default();
        let input = network.read_sources("demo.translate", &Values::new(), &cancelled, &mut fetch, interval);
        let SourceInput::Multiple(map) = input else { panic!() };
        assert!(matches!(map["translate"], SourceInput::Unconfigured));
        assert!(fetch.attempts.is_empty(), "一次性来源不得进入定时缓存");
        let cached = network.cached_sources(&fetch).expect("只有动作来源也应视为已缓存");
        let SourceInput::Multiple(map) = cached else { panic!() };
        assert!(matches!(map["translate"], SourceInput::Unconfigured));
    }

    #[test]
    fn action_sources_reject_exchange_credentials() {
        let mut fixture = post_fixture();
        fixture["sources"][0]["credential"] = serde_json::json!("llm");
        fixture["credentials"] = serde_json::json!([{
            "id": "llm",
            "label": "大模型密钥",
            "header": "Authorization",
            "prefix": "Bearer "
        }]);
        assert!(parse_network(fixture.clone()).valid(&Values::new()));
        fixture["credentials"][0]["exchange"] = serde_json::json!({
            "url": "https://api.example.com/token",
            "method": "POST",
            "body": {"$raw": "secret"},
            "token_path": "access_token",
            "expires_in_path": "expires_in"
        });
        let network = parse_network(fixture);
        let source = network.action_source("translate").unwrap();
        assert!(!network.valid_request(source), "一次性请求不得使用依赖定时缓存的令牌换取凭据");
    }

    #[test]
    fn custom_address_accepts_intranet_http_and_any_port() {
        assert!(custom_url("http://10.32.28.253:3000/v1/chat/completions").is_some());
        assert!(custom_url("https://api.example.com/v1/chat/completions").is_some());
        assert!(custom_url("http://127.0.0.1:8080/").is_some());
        assert!(custom_url("file:///etc/passwd").is_none());
        assert!(custom_url("http://user:pass@example.com/").is_none());
        assert!(custom_url("http://example.com/#frag").is_none());
    }

    #[test]
    fn whole_url_setting_only_matches_safe_setting_template() {
        assert_eq!(whole_url_setting("{settings.gateway_url}"), Some("gateway_url"));
        assert_eq!(whole_url_setting("{settings.api_key}"), None);
        assert_eq!(whole_url_setting("https://x.com/{settings.model}"), None);
        assert_eq!(whole_url_setting("{time.nowIso}"), None);
    }

    #[test]
    fn custom_address_network_validates_with_empty_hosts() {
        let fixture = serde_json::json!({
            "customAddress": true,
            "hosts": [],
            "sources": [{
                "key": "translate",
                "url": "{settings.gateway_url}",
                "method": "POST",
                "trigger": "action",
                "onAction": "translate",
                "fields": ["text"],
                "body": {"model": "{settings.model}", "messages": [{"content": "{form.text}"}]}
            }]
        });
        let network: Network = serde_json::from_value(fixture).unwrap();
        let settings = Values::from([
            ("gateway_url".into(), "http://10.32.28.253:3000/v1/chat/completions".into()),
            ("model".into(), "demo".into()),
        ]);
        assert!(network.valid(&settings), "自定义地址清单应通过校验");
        let url = network.address("http://10.32.28.253:3000/v1/chat/completions").unwrap();
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.port(), Some(3000));
        let mut rejected = serde_json::json!({
            "hosts": ["api.example.com"],
            "sources": [{
                "key": "translate", "url": "{settings.gateway_url}",
                "method": "POST", "trigger": "action", "onAction": "translate",
                "fields": ["text"], "body": {"x": "{form.text}"}
            }]
        });
        assert!(!serde_json::from_value::<Network>(rejected.clone()).unwrap().valid(&settings),
                "未声明 customAddress 时整串 URL 模板必须被拒绝");
        rejected["customAddress"] = serde_json::json!(true);
        assert!(!serde_json::from_value::<Network>(rejected).unwrap().valid(&settings),
                "customAddress 模式下 hosts 必须为空");
    }

    #[test]
    fn custom_address_rejects_upstream_authorization_modes_and_timer_sources() {
        let settings = Values::from([
            ("gateway_url".into(), "http://10.32.28.253:3000/v1/chat/completions".into()),
            ("model".into(), "demo".into()),
        ]);
        let fixture = || serde_json::json!({
            "customAddress": true,
            "hosts": [],
            "sources": [{
                "key": "translate", "url": "{settings.gateway_url}",
                "method": "POST", "trigger": "action", "onAction": "translate",
                "fields": ["text"], "body": {"model": "{settings.model}", "text": "{form.text}"}
            }]
        });
        assert!(serde_json::from_value::<Network>(fixture()).unwrap().valid(&settings),
                "基线：自定义地址 + 空 hosts + 仅动作来源应通过");

        for key in ["userUrl", "userPost", "allowPrivate"] {
            let mut manifest = fixture();
            manifest[key] = serde_json::json!(true);
            assert!(!serde_json::from_value::<Network>(manifest).unwrap().valid(&settings),
                    "customAddress 不得与上游授权模式 {key} 叠加");
        }

        // 缺失 hosts 与显式空数组在 Rust 模型中都映射为空列表；字段是否必填由
        // sdk-v1.schema.json 约束，Rust 侧只负责拒绝非空白名单。
        let mut invalid_headers = fixture();
        invalid_headers["sources"][0]["headers"] = serde_json::json!({"Bad Header": "x"});
        assert!(!serde_json::from_value::<Network>(invalid_headers).unwrap().valid(&settings),
                "customAddress 仍须经过通用请求头校验，不能因独立授权而提前放行");

        let mut duplicate_keys = fixture();
        let duplicate = duplicate_keys["sources"][0].clone();
        duplicate_keys["sources"].as_array_mut().unwrap().push(duplicate);
        assert!(!serde_json::from_value::<Network>(duplicate_keys).unwrap().valid(&settings),
                "customAddress 仍须拒绝重复来源键");

        let mut timed = fixture();
        timed["sources"][0]["trigger"] = serde_json::json!("timer");
        timed["sources"][0]["method"] = serde_json::json!("GET");
        timed["sources"][0].as_object_mut().unwrap().remove("body");
        timed["sources"][0].as_object_mut().unwrap().remove("onAction");
        timed["sources"][0].as_object_mut().unwrap().remove("fields");
        timed["sources"][0]["url"] = serde_json::json!("https://api.example.com/data");
        assert!(!serde_json::from_value::<Network>(timed).unwrap().valid(&settings),
                "自定义地址例外不扩散到定时来源：普通来源仍须走白名单");
    }

    #[test]
    fn ordinary_network_keeps_upstream_whitelist_rules() {
        let settings = Values::new();
        let manifest = serde_json::json!({
            "hosts": ["api.example.com"],
            "sources": [{"key": "feed", "url": "https://api.example.com/feed"}]
        });
        assert!(serde_json::from_value::<Network>(manifest).unwrap().valid(&settings),
                "普通白名单来源不受 customAddress 分支影响");
        let empty = serde_json::json!({"hosts": [], "sources": [{"key": "feed", "url": "https://api.example.com/feed"}]});
        assert!(!serde_json::from_value::<Network>(empty).unwrap().valid(&settings),
                "未声明 customAddress 时空 hosts 仍须被拒绝");
    }
}
