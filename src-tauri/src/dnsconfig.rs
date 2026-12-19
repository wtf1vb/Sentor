// Sentor DNS: profiles, providers and custom rules. Pure data and validation only;
// the resolver (sentor --adsdns) reads the same file, the UI edits it through dns.rs.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

pub const CATEGORY_COUNT: usize = 6;
// «Пользовательские списки»: без включённой категории правила не применяются
pub const RULES_CATEGORY: usize = 5;
pub const CUSTOM_SERVER: u8 = 7;

pub const RULE_ALLOW: u8 = 0;
pub const RULE_BLOCK: u8 = 1;
pub const RULE_TEMP: u8 = 2;
pub const TEMP_RULE_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Dns,
    Doh,
    Dot,
}

impl Protocol {
    pub fn key(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Doh => "DoH",
            Self::Dot => "DoT",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Dns => "Обычный DNS",
            Self::Doh => "DNS-over-HTTPS",
            Self::Dot => "DNS-over-TLS",
        }
    }
    pub fn note(self) -> &'static str {
        match self {
            Self::Dns => "Обычные DNS-запросы передаются без шифрования.",
            Self::Doh => "DNS-запросы передаются по защищённому соединению HTTPS.",
            Self::Dot => "Для шифрования DNS-запросов используется TLS.",
        }
    }
    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Dns => "192.0.2.1",
            Self::Doh => "https://dns.example/dns-query",
            Self::Dot => "dns.example",
        }
    }
    pub fn encrypted(self) -> bool {
        !matches!(self, Self::Dns)
    }
    pub fn default_port(self) -> u16 {
        match self {
            Self::Dns => 53,
            Self::Doh => 443,
            Self::Dot => 853,
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "dns" | "plain" => Some(Self::Dns),
            "doh" | "https" => Some(Self::Doh),
            "dot" | "tls" => Some(Self::Dot),
            _ => None,
        }
    }
}

// Неизвестный протокол в файле не должен ронять весь конфиг
fn protocol_lenient<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Protocol, D::Error> {
    let text = String::deserialize(deserializer)?;
    Ok(Protocol::parse(&text).unwrap_or(Protocol::Dns))
}

pub struct Provider {
    pub id: u8,
    pub name: &'static str,
    pub desc: &'static str,
    pub color: &'static str,
    pub logo: &'static str,
    pub protocols: &'static [Protocol],
    pub ips: &'static [&'static str],
    pub host: &'static str,
    pub path: &'static str,
    pub dot_host: &'static str,
}

// Quad9 отдаёт DoH только по HTTP/2 (RFC 8484 §5.2), а HTTP-клиент сборки говорит
// по HTTP/1.1: его шифрованный протокол здесь — DoT.
pub const PROVIDERS: [Provider; 7] = [
    Provider { id: 0, name: "Cloudflare", desc: "Универсальный DNS", color: "#ff9426", logo: "CF",
        protocols: &[Protocol::Dns, Protocol::Doh, Protocol::Dot], ips: &["1.1.1.1", "1.0.0.1"],
        host: "cloudflare-dns.com", path: "/dns-query", dot_host: "cloudflare-dns.com" },
    Provider { id: 1, name: "Google", desc: "Глобальная сеть серверов", color: "#74a3ff", logo: "G",
        protocols: &[Protocol::Dns, Protocol::Doh, Protocol::Dot], ips: &["8.8.8.8", "8.8.4.4"],
        host: "dns.google", path: "/dns-query", dot_host: "dns.google" },
    Provider { id: 2, name: "Quad9", desc: "Защита от вредоносных доменов", color: "#fc7796", logo: "9",
        protocols: &[Protocol::Dns, Protocol::Dot], ips: &["9.9.9.9", "149.112.112.112"],
        host: "dns.quad9.net", path: "/dns-query", dot_host: "dns.quad9.net" },
    Provider { id: 3, name: "AdGuard", desc: "Блокировка рекламы", color: "#62cf99", logo: "A",
        protocols: &[Protocol::Dns, Protocol::Doh, Protocol::Dot], ips: &["94.140.14.14", "94.140.15.15"],
        host: "dns.adguard-dns.com", path: "/dns-query", dot_host: "dns.adguard-dns.com" },
    Provider { id: 4, name: "NextDNS", desc: "Персональные настройки", color: "#50b8ff", logo: "N",
        protocols: &[Protocol::Dns, Protocol::Doh, Protocol::Dot], ips: &["45.90.28.0", "45.90.30.0"],
        host: "dns.nextdns.io", path: "/dns-query", dot_host: "dns.nextdns.io" },
    Provider { id: 5, name: "Mullvad DNS", desc: "Готовые наборы фильтров", color: "#efba53", logo: "M",
        protocols: &[Protocol::Doh, Protocol::Dot], ips: &["194.242.2.2"],
        host: "doh.mullvad.net", path: "/dns-query", dot_host: "dns.mullvad.net" },
    Provider { id: 6, name: "Control D", desc: "Настраиваемые профили", color: "#ac8aff", logo: "D",
        protocols: &[Protocol::Dns, Protocol::Doh, Protocol::Dot], ips: &["76.76.2.0", "76.76.10.0"],
        host: "freedns.controld.com", path: "/p2", dot_host: "p2.freedns.controld.com" },
];

pub const CUSTOM_PROVIDER_NAME: &str = "Свой DNS";
pub const CUSTOM_PROVIDER_DESC: &str = "Адрес вашего сервера";

pub fn provider(id: u8) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

pub fn supports(server: u8, protocol: Protocol) -> bool {
    if server == CUSTOM_SERVER {
        return true;
    }
    provider(server).is_some_and(|p| p.protocols.contains(&protocol))
}

// Название, подпись и источник списка для каждой категории фильтрации
pub const CATEGORIES: [(&str, &str, &str); CATEGORY_COUNT] = [
    ("Реклама", "Рекламные сети и баннеры", "HaGeZi Multi NORMAL"),
    ("Аналитика и трекеры", "Сбор статистики и отслеживание", "HaGeZi Multi PRO"),
    ("Вредоносные домены", "Сайты с вредоносным ПО", "HaGeZi TIF"),
    ("Фишинговые сайты", "Поддельные страницы входа", "Phishing Army"),
    ("Азартные игры", "Онлайн-казино и ставки", "HaGeZi Gambling"),
    ("Пользовательские списки", "Свои запреты и исключения", "Мои правила"),
];
// Список «Блокировать всегда» из настроек VPN блокирует независимо от профиля
pub const ALWAYS_CATEGORY: u8 = 6;
pub const ALWAYS_LIST_LABEL: &str = "«Блокировать всегда» из настроек VPN";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub domain: String,
    pub mode: u8,
    #[serde(default)]
    pub until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Box<Rule>>,
}

impl Rule {
    fn effective(&self, now: u64) -> Option<&Rule> {
        if self.mode == RULE_TEMP && now >= self.until {
            return self.previous.as_deref().and_then(|p| p.effective(now));
        }
        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub icon: String,
    pub desc: String,
    pub server: u8,
    #[serde(deserialize_with = "protocol_lenient")]
    pub protocol: Protocol,
    pub address: String,
    pub filters: Vec<bool>,
    pub rules: Vec<Rule>,
}

fn preset_filters(bits: &str) -> Vec<bool> {
    bits.chars().map(|c| c == '1').collect()
}

impl Default for Profile {
    fn default() -> Self {
        Profile { name: "Custom".into(), icon: "filter".into(), desc: "Пользовательские настройки".into(),
            server: 0, protocol: Protocol::Doh, address: String::new(), filters: preset_filters("111101"), rules: Vec::new() }
    }
}

impl Profile {
    pub fn custom(&self) -> bool {
        self.server == CUSTOM_SERVER
    }

    // Действующее правило для имени: подходит и сам домен, и его поддомены.
    // При пересечении побеждает более точное правило (ads.example.com точнее,
    // чем example.com), временное разрешение перекрывает прежнее правило.
    pub fn rule_for(&self, domain: &str, now: u64) -> Option<&Rule> {
        self.rules.iter()
            .filter(|rule| rule.domain == domain || domain.ends_with(&format!(".{}", rule.domain)))
            .filter_map(|rule| rule.effective(now))
            .max_by_key(|rule| rule.domain.len())
    }

    pub fn set_rule(&mut self, domain: &str, mode: u8, now: u64) {
        let prior = self.rules.iter().find(|r| r.domain == domain).cloned();
        self.rules.retain(|r| r.domain != domain);
        let mut rule = Rule {
            domain: domain.to_string(),
            mode,
            until: if mode == RULE_TEMP { now + TEMP_RULE_MS } else { 0 },
            previous: None,
        };
        if mode == RULE_TEMP {
            if let Some(p) = prior {
                if p.mode != RULE_TEMP {
                    rule.previous = Some(Box::new(p));
                } else if let Some(pp) = p.previous {
                    rule.previous = Some(pp);
                }
            }
        }
        self.rules.insert(0, rule);
        // Новое правило включает категорию, иначе оно не действовало бы
        if let Some(flag) = self.filters.get_mut(RULES_CATEGORY) {
            *flag = true;
        }
    }

    pub fn remove_rule(&mut self, domain: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.domain != domain);
        before != self.rules.len()
    }

    // Истёкшие временные разрешения возвращают прежнее правило
    fn prune_rules(&mut self, now: u64) -> bool {
        let mut changed = false;
        let mut kept = Vec::with_capacity(self.rules.len());
        for rule in std::mem::take(&mut self.rules) {
            if rule.mode == RULE_TEMP && now >= rule.until {
                changed = true;
                if let Some(previous) = rule.previous {
                    if previous.mode != RULE_TEMP {
                        kept.push(*previous);
                    }
                }
            } else {
                kept.push(rule);
            }
        }
        self.rules = kept;
        changed
    }

    fn normalize(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_string();
        if self.name.chars().count() > 24 {
            self.name = self.name.chars().take(24).collect();
        }
        if self.server != CUSTOM_SERVER && provider(self.server).is_none() {
            self.server = 0;
        }
        if !supports(self.server, self.protocol) {
            self.protocol = if self.server == CUSTOM_SERVER {
                Protocol::Doh
            } else {
                provider(self.server).map(|p| p.protocols[0]).unwrap_or(Protocol::Dns)
            };
        }
        self.filters.resize(CATEGORY_COUNT, false);
        let mut seen = std::collections::HashSet::new();
        // Временное разрешение без срока считается истёкшим и убирается
        self.rules.retain(|r| valid_domain(&r.domain) && !(r.mode == RULE_TEMP && r.until == 0) && seen.insert(r.domain.clone()));
        for rule in &mut self.rules {
            if rule.mode > RULE_TEMP {
                rule.mode = RULE_BLOCK;
            }
        }
        if self.custom() {
            self.address = self.address.trim().to_string();
            parse_target(self.server, self.protocol, &self.address)?;
        } else {
            self.address.clear();
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub profiles: Vec<Profile>,
    pub active: usize,
    pub logging: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        default_config()
    }
}

pub fn default_config() -> DnsConfig {
    let profile = |name: &str, icon: &str, desc: &str, server: u8, protocol: Protocol, bits: &str| Profile {
        name: name.into(), icon: icon.into(), desc: desc.into(), server, protocol, address: String::new(),
        filters: preset_filters(bits), rules: Vec::new(),
    };
    DnsConfig {
        profiles: vec![
            profile("Privacy", "lock", "Шифрование DNS и блокировка трекеров", 0, Protocol::Doh, "111101"),
            profile("Gaming", "zap", "Низкая задержка и базовая защита", 0, Protocol::Dns, "001101"),
            profile("Family", "users", "Фильтрация рекламы, фишинга и азартных игр", 3, Protocol::Dot, "111111"),
            profile("Maximum", "protect", "Все категории фильтрации", 3, Protocol::Dot, "111111"),
            Profile::default(),
        ],
        active: 0,
        logging: true,
    }
}

impl DnsConfig {
    pub fn load(tools: &Path) -> DnsConfig {
        let mut config = match std::fs::read(crate::paths::dns_config_path(tools)) {
            Ok(data) => serde_json::from_slice::<DnsConfig>(&data).unwrap_or_default(),
            Err(_) => DnsConfig::default(),
        };
        config.normalize();
        config
    }

    pub fn save(&self, tools: &Path) -> Result<(), String> {
        crate::store::atomic_write_json(&crate::paths::dns_config_path(tools), self)
    }

    pub fn profile(&self) -> &Profile {
        &self.profiles[self.active.min(self.profiles.len() - 1)]
    }

    pub fn profile_mut(&mut self) -> &mut Profile {
        let index = self.active.min(self.profiles.len() - 1);
        &mut self.profiles[index]
    }

    // Чинит значения, которые не должны ронять резолвер или интерфейс
    pub fn normalize(&mut self) {
        if self.profiles.is_empty() {
            *self = DnsConfig::default();
        }
        let mut names: Vec<String> = Vec::new();
        let mut kept = Vec::with_capacity(self.profiles.len());
        for mut profile in self.profiles.drain(..) {
            if profile.normalize().is_err() {
                // Свои правила не существуют без адреса своего сервера
                profile.server = 0;
                profile.protocol = Protocol::Doh;
                profile.address.clear();
                let _ = profile.normalize();
            }
            if profile.name.is_empty() {
                profile.name = "Profile".into();
            }
            let base = profile.name.clone();
            let mut name = base.clone();
            let mut n = 2;
            while names.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                name = format!("{} {}", base, n);
                n += 1;
            }
            profile.name = name;
            names.push(profile.name.clone());
            kept.push(profile);
        }
        self.profiles = kept;
        self.active = self.active.min(self.profiles.len() - 1);
    }

    pub fn prune_rules(&mut self, now: u64) -> bool {
        let mut changed = false;
        for profile in &mut self.profiles {
            changed |= profile.prune_rules(now);
        }
        changed
    }

    pub fn create_profile(&mut self, name: &str) -> Result<usize, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 24 || name.chars().any(char::is_control) {
            return Err("Название — от 1 до 24 символов в одну строку".into());
        }
        if self.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(name)) {
            return Err("Профиль с таким названием уже есть".into());
        }
        if self.profiles.len() >= 24 {
            return Err("Слишком много профилей".into());
        }
        let mut copy = self.profile().clone();
        copy.name = name.to_string();
        copy.icon = "filter".into();
        copy.desc = "Пользовательские настройки".into();
        self.profiles.push(copy);
        self.active = self.profiles.len() - 1;
        Ok(self.active)
    }
}

// Строгий ASCII-домен: в DNS приходят уже punycode-имена, прочее не сработало бы
pub fn valid_domain(input: &str) -> bool {
    let s = input.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || s.split('.').count() < 2 || s.parse::<IpAddr>().is_ok() {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            // дефис внутри метки обычен: google-apis… и все punycode-имена xn--…
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

pub fn normalize_domain(input: &str) -> Option<String> {
    let s = input.trim().trim_end_matches('.').to_lowercase();
    if valid_domain(&s) { Some(s) } else { None }
}

// Куда идти запросам: имя для SNI, порт, путь для DoH и адреса, если известны
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    pub ips: Vec<IpAddr>,
}

fn valid_hostname(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || valid_domain(host)
}

fn split_host_port(text: &str) -> (String, Option<String>) {
    if let Some(rest) = text.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            return (host.to_string(), tail.strip_prefix(':').map(str::to_string));
        }
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => (host.to_string(), Some(port.to_string())),
        _ => (text.to_string(), None),
    }
}

fn port_number(port: Option<String>, default: u16) -> Result<u16, String> {
    match port {
        None => Ok(default),
        Some(text) => text.parse::<u32>().ok().filter(|p| (1..=65535).contains(p)).map(|p| p as u16)
            .ok_or_else(|| "Порт — число от 1 до 65535".to_string()),
    }
}

pub fn parse_target(server: u8, protocol: Protocol, address: &str) -> Result<Target, String> {
    if server != CUSTOM_SERVER {
        let p = provider(server).ok_or("Неизвестный DNS-провайдер")?;
        let host = if protocol == Protocol::Dot { p.dot_host } else { p.host };
        return Ok(Target {
            host: host.to_string(),
            port: protocol.default_port(),
            path: (protocol == Protocol::Doh).then(|| p.path.to_string()),
            ips: p.ips.iter().filter_map(|ip| ip.parse().ok()).collect(),
        });
    }
    let text = address.trim();
    if text.is_empty() {
        return Err("Укажи адрес DNS-сервера".into());
    }
    if text.len() > 200 {
        return Err("Адрес слишком длинный".into());
    }
    if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("В адресе не должно быть пробелов и служебных символов".into());
    }
    match protocol {
        Protocol::Doh => {
            let url = url::Url::parse(text).map_err(|_| "Это не адрес вида https://dns.example/dns-query".to_string())?;
            if url.scheme() != "https" {
                return Err("Адрес DoH начинается с https://".into());
            }
            if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
                return Err("В адресе не должно быть логина, пароля или #".into());
            }
            let host = url.host_str().ok_or("В адресе нет имени сервера")?.trim_matches(['[', ']']).to_string();
            let path = match url.path() {
                "" | "/" => return Err("Укажи путь после имени, например /dns-query".into()),
                path => path.to_string(),
            };
            let query = url.query().map(|q| format!("?{}", q)).unwrap_or_default();
            let ip = host.parse::<IpAddr>().ok();
            if ip.is_none() && !valid_hostname(&host) {
                return Err("Некорректное имя сервера".into());
            }
            let port = url.port().unwrap_or(443);
            if port == 0 {
                return Err("Порт — число от 1 до 65535".into());
            }
            Ok(Target { host, port, path: Some(format!("{}{}", path, query)), ips: ip.into_iter().collect() })
        }
        Protocol::Dns | Protocol::Dot => {
            if let Ok(ip) = text.parse::<IpAddr>() {
                return Ok(Target { host: ip.to_string(), port: protocol.default_port(), path: None, ips: vec![ip] });
            }
            let (host, port) = split_host_port(text);
            let port = port_number(port, protocol.default_port())?;
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(Target { host: ip.to_string(), port, path: None, ips: vec![ip] });
            }
            if !valid_hostname(&host) {
                return Err("Укажи IP или имя сервера, например dns.example".into());
            }
            let ips = if host.eq_ignore_ascii_case("localhost") {
                vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]
            } else {
                Vec::new()
            };
            Ok(Target { host: host.to_lowercase(), port, path: None, ips })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 {
        1_000_000
    }

    #[test]
    fn default_profiles_match_the_approved_mockup_without_bindings() {
        let config = default_config();
        assert_eq!(config.profiles.len(), 5);
        let names: Vec<&str> = config.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Privacy", "Gaming", "Family", "Maximum", "Custom"]);
        assert_eq!(config.profiles[0].protocol, Protocol::Doh);
        assert_eq!(config.profiles[1].protocol, Protocol::Dns);
        assert!(config.profiles.iter().all(|p| p.filters.len() == CATEGORY_COUNT));
        assert_eq!(config.profiles[0].filters, preset_filters("111101"));
        assert_eq!(config.profiles[1].filters, preset_filters("001101"));
        assert_eq!(config.profiles[3].filters, vec![true; 6]);
        assert!(config.logging);
        // Категории «Социальные сети» больше нет — её бит в пресетах отсутствует
        assert_eq!(CATEGORIES.iter().filter(|c| c.0.contains("Социаль")).count(), 0);
    }

    #[test]
    fn providers_list_seven_and_support_only_their_protocols() {
        for (index, p) in PROVIDERS.iter().enumerate() {
            assert_eq!(p.id as usize, index);
            assert!(!p.ips.is_empty());
            for ip in p.ips {
                ip.parse::<IpAddr>().expect("provider ip");
            }
            if p.protocols.contains(&Protocol::Doh) {
                assert!(!p.path.is_empty());
            }
        }
        assert!(supports(0, Protocol::Doh) && supports(0, Protocol::Dot) && supports(0, Protocol::Dns));
        assert!(!supports(2, Protocol::Doh));
        assert!(!supports(5, Protocol::Dns));
        assert!(supports(CUSTOM_SERVER, Protocol::Dot));
        assert!(provider(CUSTOM_SERVER).is_none());
        assert_eq!(CATEGORIES.len(), CATEGORY_COUNT);
        assert_eq!(RULES_CATEGORY, 5);
    }

    #[test]
    fn protocol_helpers_cover_every_variant() {
        for (text, want) in [("DoH", Protocol::Doh), ("dot", Protocol::Dot), ("PLAIN", Protocol::Dns), ("tls", Protocol::Dot), ("https", Protocol::Doh)] {
            assert_eq!(Protocol::parse(text), Some(want));
        }
        assert_eq!(Protocol::parse("doq"), None);
        assert_eq!(Protocol::Dot.default_port(), 853);
        assert_eq!(Protocol::Dns.default_port(), 53);
        assert_eq!(Protocol::Doh.default_port(), 443);
        assert!(!Protocol::Dns.encrypted());
        assert!(Protocol::Doh.encrypted() && Protocol::Dot.encrypted());
        for p in [Protocol::Dns, Protocol::Doh, Protocol::Dot] {
            assert_eq!(p.key().len(), 3);
            assert!(!p.label().is_empty() && !p.note().is_empty() && !p.placeholder().is_empty());
        }
        assert_eq!(serde_json::to_string(&Protocol::Dot).unwrap(), "\"dot\"");
    }

    #[test]
    fn rules_replace_each_other_and_temporary_allow_restores_the_previous_one() {
        let mut profile = Profile::default();
        profile.set_rule("example.com", RULE_BLOCK, now());
        assert_eq!(profile.rule_for("example.com", now()).map(|r| r.mode), Some(RULE_BLOCK));
        assert_eq!(profile.rule_for("ads.example.com", now()).map(|r| r.mode), Some(RULE_BLOCK));
        assert_eq!(profile.rule_for("notexample.com", now()), None);
        profile.set_rule("example.com", RULE_TEMP, now());
        let active = profile.rule_for("example.com", now()).unwrap();
        assert_eq!(active.mode, RULE_TEMP);
        assert_eq!(active.until, now() + TEMP_RULE_MS);
        assert_eq!(active.previous.as_deref().map(|r| r.mode), Some(RULE_BLOCK));
        // Пока разрешение действует, блокировка не действует
        assert_eq!(profile.rule_for("example.com", now() + 1).map(|r| r.mode), Some(RULE_TEMP));
        // Через десять минут без правки конфига возвращается прежняя блокировка
        assert_eq!(profile.rule_for("example.com", now() + TEMP_RULE_MS).map(|r| r.mode), Some(RULE_BLOCK));
        profile.set_rule("example.com", RULE_ALLOW, now());
        assert_eq!(profile.rules.len(), 1);
        assert_eq!(profile.rule_for("example.com", now()).map(|r| r.mode), Some(RULE_ALLOW));
    }

    #[test]
    fn the_more_specific_rule_wins_over_a_parent_domain() {
        let mut profile = Profile::default();
        profile.set_rule("example.com", RULE_BLOCK, now());
        assert_eq!(profile.rule_for("x.ads.example.com", now()).map(|r| r.mode), Some(RULE_BLOCK));
        profile.set_rule("ads.example.com", RULE_ALLOW, now());
        assert_eq!(profile.rule_for("x.ads.example.com", now()).map(|r| r.domain.as_str()), Some("ads.example.com"));
        assert_eq!(profile.rule_for("www.example.com", now()).map(|r| r.mode), Some(RULE_BLOCK));
        // Истёкшее временное правило больше не считается
        profile.set_rule("ads.example.com", RULE_TEMP, now());
        assert_eq!(profile.rule_for("x.ads.example.com", now() + TEMP_RULE_MS).map(|r| r.mode), Some(RULE_ALLOW));
    }

    #[test]
    fn prune_replaces_expired_temporary_rules_and_drops_their_timeless_twins() {
        let mut config = default_config();
        config.profile_mut().filters[RULES_CATEGORY] = false;
        config.profile_mut().set_rule("a.example", RULE_BLOCK, now());
        config.profile_mut().set_rule("b.example", RULE_TEMP, now());
        // set_rule включает категорию — так же, как в макете
        assert!(config.profile().filters[RULES_CATEGORY]);
        assert!(!config.prune_rules(now() + 1));
        let late = now() + TEMP_RULE_MS + 1;
        assert!(config.prune_rules(late));
        let profile = config.profile();
        assert_eq!(profile.rule_for("a.example", late).map(|r| r.mode), Some(RULE_BLOCK));
        assert_eq!(profile.rule_for("b.example", late), None);
        assert_eq!(profile.rules.len(), 1);
        // Чужое правило не удаляется, своё удаляется
        assert!(!config.profile_mut().remove_rule("missing.example"));
        assert!(config.profile_mut().remove_rule("a.example"));
        assert!(config.profile().rules.is_empty());
    }

    #[test]
    fn temporary_allow_over_temporary_allow_keeps_the_original_rule() {
        let mut profile = Profile::default();
        profile.set_rule("x.example", RULE_BLOCK, now());
        profile.set_rule("x.example", RULE_TEMP, now());
        profile.set_rule("x.example", RULE_TEMP, now() + 1000);
        let mid = now() + TEMP_RULE_MS + 500;
        assert_eq!(profile.rule_for("x.example", mid).map(|r| r.mode), Some(RULE_TEMP));
        let late = now() + 1000 + TEMP_RULE_MS;
        assert_eq!(profile.rule_for("x.example", late).map(|r| r.mode), Some(RULE_BLOCK));
    }

    #[test]
    fn domain_validation_is_strict() {
        for good in ["example.com", "a.b.example", "xn--e1afmkfd.xn--p1ai", "_ldap._tcp.example.com", "Example.COM."] {
            assert!(valid_domain(good), "{}", good);
        }
        for bad in ["", "localhost", "example", "https://example.com", "example.com/", "exa mple.com", "a..b", "-a.example",
            "a-.example", "192.0.2.1", "::1", "example.com:53", "a#b.example", "пример.рф"] {
            assert!(!valid_domain(bad), "{:?}", bad);
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(!valid_domain(&long));
        let too_long = format!("{}.com", "a".repeat(250));
        assert!(!valid_domain(&too_long));
        assert_eq!(normalize_domain(" Example.COM. "), Some("example.com".into()));
        assert_eq!(normalize_domain("bad"), None);
    }

    #[test]
    fn custom_targets_are_parsed_per_protocol() {
        let doh = parse_target(CUSTOM_SERVER, Protocol::Doh, "https://dns.example/dns-query?edns=1").unwrap();
        assert_eq!((doh.host.as_str(), doh.port, doh.path.as_deref()), ("dns.example", 443, Some("/dns-query?edns=1")));
        assert!(doh.ips.is_empty());
        let doh_ip = parse_target(CUSTOM_SERVER, Protocol::Doh, "https://192.0.2.1:8443/query").unwrap();
        assert_eq!(doh_ip.ips, vec![IpAddr::V4("192.0.2.1".parse().unwrap())]);
        assert_eq!(doh_ip.port, 8443);
        let doh_v6 = parse_target(CUSTOM_SERVER, Protocol::Doh, "https://[2001:db8::1]/dns-query").unwrap();
        assert_eq!(doh_v6.host, "2001:db8::1");
        assert_eq!(doh_v6.ips.len(), 1);
        let dot = parse_target(CUSTOM_SERVER, Protocol::Dot, "dns.example").unwrap();
        assert_eq!((dot.host.as_str(), dot.port), ("dns.example", 853));
        let dns = parse_target(CUSTOM_SERVER, Protocol::Dns, "[2001:db8::1]:5353").unwrap();
        assert_eq!((dns.host.as_str(), dns.port, dns.ips.len()), ("2001:db8::1", 5353, 1));
        let bare_v6 = parse_target(CUSTOM_SERVER, Protocol::Dot, "2001:db8::1").unwrap();
        assert_eq!((bare_v6.port, bare_v6.ips.len()), (853, 1));
        let plain = parse_target(CUSTOM_SERVER, Protocol::Dns, "192.0.2.53").unwrap();
        assert_eq!((plain.host.as_str(), plain.port, plain.ips.len()), ("192.0.2.53", 53, 1));
        let local = parse_target(CUSTOM_SERVER, Protocol::Dns, "LocalHost:5300").unwrap();
        assert_eq!((local.host.as_str(), local.port, local.ips.len()), ("localhost", 5300, 2));
        for bad in ["", "http://dns.example/dns-query", "https://dns.example", "https://dns.example/", "ftp://x.example/a",
            "https://user:pw@dns.example/dns-query", "https://dns.example/dns-query#x", "https://dns example/a", "https://dns.example/b c",
            "https://dns.example:0/a", "https://dns.example:70000/a"] {
            assert!(parse_target(CUSTOM_SERVER, Protocol::Doh, bad).is_err(), "{:?}", bad);
        }
        for bad in ["это не адрес", "dns example", "dns.example:bad", "dns.example:0", "dns.example:70000", "dns.example:-1", "[2001:db8::1"] {
            assert!(parse_target(CUSTOM_SERVER, Protocol::Dns, bad).is_err(), "{:?}", bad);
            assert!(parse_target(CUSTOM_SERVER, Protocol::Dot, bad).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn preset_targets_come_from_the_table() {
        let t = parse_target(0, Protocol::Doh, "").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.path.as_deref(), t.ips.len()), ("cloudflare-dns.com", 443, Some("/dns-query"), 2));
        let t = parse_target(5, Protocol::Dot, "").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.path), ("dns.mullvad.net", 853, None));
        let t = parse_target(4, Protocol::Dns, "").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("dns.nextdns.io", 53));
        assert!(parse_target(8, Protocol::Dns, "").is_err());
    }

    #[test]
    fn normalize_repairs_a_damaged_config_instead_of_panicking() {
        let mut config = default_config();
        config.profiles.truncate(1);
        config.active = 9;
        config.profiles[0].filters = vec![true];
        config.profiles[0].server = 99;
        config.profiles[0].rules = vec![
            Rule { domain: "bad domain".into(), mode: 9, until: 0, previous: None },
            Rule { domain: "ok.example".into(), mode: 200, until: 0, previous: None },
            Rule { domain: "tmp.example".into(), mode: RULE_TEMP, until: 0, previous: None },
        ];
        config.normalize();
        assert_eq!(config.active, 0);
        let p = config.profile();
        assert_eq!(p.filters.len(), CATEGORY_COUNT);
        assert_eq!(p.server, 0);
        assert_eq!(p.protocol, Protocol::Doh);
        // «bad domain» отброшен, неизвестный режим стал блокировкой, разрешение без срока убрано
        assert_eq!(p.rules.len(), 1);
        assert_eq!((p.rules[0].domain.as_str(), p.rules[0].mode), ("ok.example", RULE_BLOCK));
        // Протокол, которого у провайдера нет, заменяется первым доступным
        config.profiles[0].server = 2;
        config.profiles[0].protocol = Protocol::Doh;
        config.normalize();
        assert_eq!((config.profile().server, config.profile().protocol), (2, Protocol::Dns));
        config.profiles.clear();
        config.normalize();
        assert_eq!(config.profiles.len(), 5);
        assert_eq!(config.active, 0);
    }

    #[test]
    fn invalid_custom_server_falls_back_and_names_stay_unique() {
        let mut config = default_config();
        config.active = 4;
        config.profile_mut().server = CUSTOM_SERVER;
        config.profile_mut().protocol = Protocol::Doh;
        config.profile_mut().address = "not a url".into();
        config.profile_mut().name = "privacy".into();
        config.normalize();
        let p = config.profile();
        assert_eq!((p.server, p.protocol), (0, Protocol::Doh));
        assert!(p.address.is_empty());
        assert_eq!(p.name, "privacy 2");
        assert!(config.create_profile("PRIVACY").is_err());
        assert!(config.create_profile("   ").is_err());
        assert!(config.create_profile("a\nb").is_err());
        let index = config.create_profile("Работа").unwrap();
        assert_eq!(index, config.active);
        assert_eq!(config.profile().name, "Работа");
        // Новый профиль копирует настройки текущего
        assert_eq!(config.profile().filters, config.profiles[4].filters);
        assert_eq!(config.profile().icon, "filter");
        let valid = config.create_profile("  Свой  ").unwrap();
        assert_eq!(config.profiles[valid].name, "Свой");
    }

    #[test]
    fn custom_address_is_checked_against_the_protocol() {
        let mut config = default_config();
        config.active = 4;
        let p = config.profile_mut();
        p.server = CUSTOM_SERVER;
        p.protocol = Protocol::Doh;
        p.address = " https://Dns.Example/dns-query ".into();
        config.normalize();
        let p = config.profile();
        assert!(p.custom());
        assert_eq!(p.address, "https://Dns.Example/dns-query");
        // Тот же адрес с протоколом DoT — ошибка: профиль не остаётся со сломанным сервером
        let p = config.profile_mut();
        p.protocol = Protocol::Dot;
        config.normalize();
        assert_eq!((config.profile().server, config.profile().protocol), (0, Protocol::Doh));
        assert!(config.profile().address.is_empty());
    }

    #[test]
    fn config_round_trips_through_json_with_lenient_protocol() {
        let dir = std::env::temp_dir().join(format!("sentor-dns-config-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = default_config();
        config.profile_mut().set_rule("example.com", RULE_TEMP, 5);
        config.save(&dir).unwrap();
        let loaded = DnsConfig::load(&dir);
        assert_eq!(loaded.profiles[0].rules.len(), 1);
        assert_eq!(loaded.profiles[0].rules[0].domain, "example.com");
        assert_eq!(loaded.profiles[0].rules[0].until, 5 + TEMP_RULE_MS);
        assert_eq!(loaded.active, 0);
        assert_eq!(loaded.logging, true);
        // Чужой формат не падает: неизвестный протокол превращается в обычный DNS
        let path = crate::paths::dns_config_path(&dir);
        std::fs::write(&path, br#"{"profiles":[{"name":"X","server":0,"protocol":"quic","filters":[true]}],"active":0}"#).unwrap();
        let loaded = DnsConfig::load(&dir);
        assert_eq!(loaded.profile().protocol, Protocol::Dns);
        assert_eq!(loaded.profile().filters.len(), CATEGORY_COUNT);
        assert_eq!(loaded.profile().name, "X");
        std::fs::write(&path, b"{broken").unwrap();
        assert_eq!(DnsConfig::load(&dir), default_config());
        // Отсутствующий файл — тоже конфиг по умолчанию
        let _ = std::fs::remove_file(&path);
        assert_eq!(DnsConfig::load(&dir), default_config());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
