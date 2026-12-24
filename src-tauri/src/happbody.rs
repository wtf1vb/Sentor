// Расшифровка тела подписки Happ.
//
// Официальный формат Happ («Subscription Content Encryption»):
//   • алгоритм — AES-128-GCM;
//   • ключ — 16 байт, выбирается по параметру `key=keyNN` в ссылке подписки
//     (это идентификатор ключа, а не сам ключ);
//   • IV — фиксированные 12 байт "kkkkkkkkkkkk";
//   • тег аутентификации — Base64 в HTTP-заголовке `Encrypt-Tag`;
//   • тело ответа — Base64 от шифртекста (без тега).
//
// Ключи key01..key90 — публичные константы клиента Happ: key02 опубликован в
// документации Happ, остальные — в открытом клиенте/библиотеке happ-sub
// (src/keys/gen1.rs). Это не пользовательские секреты, а константы протокола.

use aead::generic_array::GenericArray;
use aead::{Aead, KeyInit};

// IV длиной 12 байт — фиксированная строка из документации Happ.
const HAPP_BODY_IV: &[u8; 12] = b"kkkkkkkkkkkk";

// Таблица ключей тела подписки Happ (16 байт каждый, литералы проверяются
// компилятором на точную длину).
pub const BODY_KEYS: [(&str, &[u8; 16]); 90] = [
    ("key01", b"key01:3jk#R2d&Dd"),
    ("key02", b"key02:+]%4ij#P\"/"),
    ("key03", b"key03:?&YNg/\"L3}"),
    ("key04", b"key04:+-4b\"-?S${"),
    ("key05", b"key05:N5<a/(~jJ'"),
    ("key06", b"key06:s5\\[\"=`uC/"),
    ("key07", b"key07:(H+b'')_@5"),
    ("key08", b"key08:W'=)[/~i9w"),
    ("key09", b"key09:'2%`C~>)_d"),
    ("key10", b"key10:)\\'h]*#7MP"),
    ("key11", b"key11:8czu(\"@iNc"),
    ("key12", b"key12:uVcs9Zu3/a"),
    ("key13", b"key13:.$Fo`Fij<4"),
    ("key14", b"key14:.'Y|JZ:6>2"),
    ("key15", b"key15:%evBhvjA7I"),
    ("key16", b"key16:Itz_85q'pJ"),
    ("key17", b"key17:~80#<+vdDz"),
    ("key18", b"key18:t_?D9L\\Ryx"),
    ("key19", b"key19:0y2[Lu~Vie"),
    ("key20", b"key20:k6-NfJ~X|="),
    ("key21", b"key21:b&#Yz8kOQ`"),
    ("key22", b"key22:?yVq\\>C85o"),
    ("key23", b"key23:*Y,XaEb^?;"),
    ("key24", b"key24:Cf?`iTg**m"),
    ("key25", b"key25:SZy?NtY'sD"),
    ("key26", b"key26:~9PWlvF3vu"),
    ("key27", b"key27:g7v\\=gw!um"),
    ("key28", b"key28:^1S,.rjONR"),
    ("key29", b"key29:'\"}jLF=xrQ"),
    ("key30", b"key30:NAx]P=Ze~;"),
    ("key31", b"key31:|^<pTuLfJ}"),
    ("key32", b"key32:y,QN`~0&oB"),
    ("key33", b"key33:|2Y)f2V=o{"),
    ("key34", b"key34:hr3\"wl@x36"),
    ("key35", b"key35:N2X^t&wL\"C"),
    ("key36", b"key36:D)gR~~guy^"),
    ("key37", b"key37:??Io;%5}9a"),
    ("key38", b"key38:/C!_mkk0z4"),
    ("key39", b"key39:&t7yT\\<iNA"),
    ("key40", b"key40:a+7y(ZOah@"),
    ("key41", b"key41:[Z;2nlC[-="),
    ("key42", b"key42:[txj,@M6o^"),
    ("key43", b"key43:>|/?c(F^.>"),
    ("key44", b"key44:/z-k>=u/RC"),
    ("key45", b"key45:-vcsE>{A8L"),
    ("key46", b"key46:}Y_k|q{ykO"),
    ("key47", b"key47:'D4WK2x%a^"),
    ("key48", b"key48:Y&(\"Ig!FD<"),
    ("key49", b"key49:&CDMLBlN_\""),
    ("key50", b"key50:[5CZaAO29R"),
    ("key51", b"key51:PuS[-phW7F"),
    ("key52", b"key52:/)\"vscxS<g"),
    ("key53", b"key53:M7s$Uw9a)+"),
    ("key54", b"key54:kNq{Wex<Q."),
    ("key55", b"key55:!}3`@5&V;Z"),
    ("key56", b"key56:[(Syx7*X6z"),
    ("key57", b"key57:hAzEYnv$%g"),
    ("key58", b"key58:MZNtN\\2$=*"),
    ("key59", b"key59:JaH)=`N)Z4"),
    ("key60", b"key60:uuOcF\"MpRl"),
    ("key61", b"key61:6cL1c8mReJ"),
    ("key62", b"key62:tE*J);xhbY"),
    ("key63", b"key63:~G9,9)`sbo"),
    ("key64", b"key64:l!1u$+p5)k"),
    ("key65", b"key65::{kcD\"{L&h"),
    ("key66", b"key66:#6j+<4l},G"),
    ("key67", b"key67:OIVG<:j{7:"),
    ("key68", b"key68:%O'{z.YTO'"),
    ("key69", b"key69:z=;i?wR5Jc"),
    ("key70", b"key70:<rt-F?$za`"),
    ("key71", b"key71:i&T*#8U-iu"),
    ("key72", b"key72:$C2SXN)F%z"),
    ("key73", b"key73:xlslY*ruT'"),
    ("key74", b"key74:|XAjsvqbYz"),
    ("key75", b"key75:|0$l>U?1SP"),
    ("key76", b"key76:re_S:Lg7fo"),
    ("key77", b"key77:0C~l*4-vXQ"),
    ("key78", b"key78:P=~C65(`tt"),
    ("key79", b"key79:!oqhaQ3Bv%"),
    ("key80", b"key80:%Q#]-6!^NZ"),
    ("key81", b"key81:8\\:gpC)1Bl"),
    ("key82", b"key82:#$_VUhdOEx"),
    ("key83", b"key83:i{;2`~\"zd*"),
    ("key84", b"key84:S9]r37UiGF"),
    ("key85", b"key85:!=F$B_/ZQD"),
    ("key86", b"key86:E|LW}9ZMrI"),
    ("key87", b"key87:*6*tZ^P$l|"),
    ("key88", b"key88:5woZZi~\\Rl"),
    ("key89", b"key89:;U&Vz;}wZK"),
    ("key90", b"key90:]V?>z-N^V:"),
];

// Ключ по идентификатору из параметра key (key01..key90, регистр не важен).
pub fn key_for_id(key_id: &str) -> Option<&'static [u8; 16]> {
    let id = key_id.trim();
    BODY_KEYS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(id))
        .map(|(_, key)| *key)
}

// Идентификатор ключа из ссылки подписки: ?key=key02 (это не сам ключ).
pub fn key_id_from_url(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    let mut found = None;
    for (name, value) in parsed.query_pairs() {
        if name.eq_ignore_ascii_case("key") {
            let value = value.trim();
            if !value.is_empty() {
                found = Some(value.to_string());
            }
        }
    }
    found
}

// Base64 → байты: обычный или URL-safe алфавит, с паддингом и без, с переносами.
fn b64_bytes(s: &str) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let text = compact.trim();
    if text.is_empty() {
        return Err("пустые данные".into());
    }
    let pad = (4 - text.len() % 4) % 4;
    if pad > 0 {
        let padded = format!("{}{}", text, "=".repeat(pad));
        if let Ok(d) = STANDARD.decode(padded.as_bytes()) {
            return Ok(d);
        }
        if let Ok(d) = URL_SAFE.decode(padded.as_bytes()) {
            return Ok(d);
        }
    }
    for engine in [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
        if let Ok(d) = engine.decode(text.as_bytes()) {
            return Ok(d);
        }
    }
    Err("не удалось декодировать base64".into())
}

// Расшифровать тело подписки Happ:
//   body_b64 — Base64 тела ответа (шифртекст без тега),
//   tag_b64  — Base64 значения заголовка Encrypt-Tag (16 байт),
//   key_id   — значение параметра key из ссылки подписки.
pub fn decrypt_body(body_b64: &str, tag_b64: &str, key_id: &str) -> Result<Vec<u8>, String> {
    let key = key_for_id(key_id)
        .ok_or_else(|| format!("неизвестный ключ шифрования подписки ({})", key_id.trim()))?;
    let mut ct = b64_bytes(body_b64).map_err(|e| format!("тело зашифрованного ответа: {}", e))?;
    let tag = b64_bytes(tag_b64).map_err(|e| format!("Encrypt-Tag: {}", e))?;
    if tag.len() != 16 {
        return Err(format!("Encrypt-Tag: ожидается 16 байт, получено {}", tag.len()));
    }
    // aes-gcm принимает шифртекст и тег одним буфером
    ct.extend_from_slice(&tag);
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key.as_slice()).map_err(|e| e.to_string())?;
    cipher
        .decrypt(GenericArray::from_slice(HAPP_BODY_IV), ct.as_ref())
        .map_err(|_| "не удалось расшифровать ответ (неверный ключ или Encrypt-Tag)".to_string())
}

// Заголовок из списка (имя без учёта регистра).
fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

// Если в заголовках есть Encrypt-Tag — расшифровать тело по ключу из URL.
// Без Encrypt-Tag возвращает тело как есть. URL, токены и тело в ошибки не попадают.
pub fn decrypt_if_encrypted(
    headers: &[(String, String)],
    url: &str,
    body: &str,
) -> Result<String, String> {
    let tag = header(headers, "encrypt-tag").trim();
    if tag.is_empty() {
        return Ok(body.to_string());
    }
    let key_id = key_id_from_url(url)
        .ok_or_else(|| "зашифрованный ответ: в ссылке подписки нет параметра key".to_string())?;
    let plain = decrypt_body(body, tag, &key_id)?;
    Ok(String::from_utf8_lossy(&plain).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn encrypt(plain: &[u8], key_id: &str) -> (String, String) {
        let key = key_for_id(key_id).unwrap();
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key.as_slice()).unwrap();
        let mut out = cipher
            .encrypt(GenericArray::from_slice(HAPP_BODY_IV), plain)
            .unwrap();
        let tag = out.split_off(out.len() - 16);
        (
            base64::engine::general_purpose::STANDARD.encode(out),
            base64::engine::general_purpose::STANDARD.encode(tag),
        )
    }

    #[test]
    fn key_table_has_90_distinct_16_byte_keys() {
        assert_eq!(BODY_KEYS.len(), 90);
        for (i, (name, key)) in BODY_KEYS.iter().enumerate() {
            assert_eq!(*name, format!("key{:02}", i + 1));
            assert_eq!(key.len(), 16);
        }
        assert_eq!(key_for_id("key02"), Some(b"key02:+]%4ij#P\"/"));
        assert_eq!(key_for_id("KEY90"), Some(b"key90:]V?>z-N^V:"));
        assert!(key_for_id("key00").is_none());
        assert!(key_for_id("key91").is_none());
    }

    #[test]
    fn key_id_is_read_from_url_query() {
        let url = "https://panel.example/sub/abc?key=key07&other=1";
        assert_eq!(key_id_from_url(url).as_deref(), Some("key07"));
        assert_eq!(key_id_from_url("https://panel.example/sub/abc").as_deref(), None);
        assert_eq!(key_id_from_url("not a url").as_deref(), None);
    }

    #[test]
    fn decrypts_body_with_tag_from_header() {
        let plain = b"#profile-title: Test\nvless://x@a.example:443#A\n";
        for id in ["key01", "key02", "key47", "key90"] {
            let (body, tag) = encrypt(plain, id);
            let headers = vec![("Encrypt-Tag".to_string(), tag)];
            let url = format!("https://panel.example/sub/abc?key={}", id);
            assert_eq!(decrypt_if_encrypted(&headers, &url, &body).unwrap(), String::from_utf8_lossy(plain));
        }
    }

    #[test]
    fn plain_body_without_tag_is_returned_as_is() {
        let headers = vec![("Content-Type".to_string(), "text/plain".to_string())];
        let body = "vless://x@a.example:443#A";
        assert_eq!(decrypt_if_encrypted(&headers, "https://panel.example/sub", body).unwrap(), body);
    }

    #[test]
    fn errors_do_not_contain_url_or_body() {
        let (body, tag) = encrypt(b"vless://x@a.example:443#A", "key02");
        let headers = vec![("encrypt-tag".to_string(), tag)];
        // неверный ключ
        let wrong = decrypt_if_encrypted(&headers, "https://panel.example/sub/secret-token?key=key01", &body).unwrap_err();
        assert!(wrong.contains("не удалось расшифровать"));
        assert!(!wrong.contains("secret-token"));
        // нет параметра key
        let no_key = decrypt_if_encrypted(&headers, "https://panel.example/sub/secret-token", &body).unwrap_err();
        assert!(no_key.contains("нет параметра key"));
        assert!(!no_key.contains("secret-token"));
        // неизвестный key
        let unknown = decrypt_if_encrypted(&headers, "https://panel.example/sub/secret-token?key=key99", &body).unwrap_err();
        assert!(unknown.contains("неизвестный ключ"));
        assert!(!unknown.contains("secret-token"));
        // корректный ключ работает
        assert_eq!(
            decrypt_if_encrypted(&headers, "https://panel.example/sub/secret-token?key=key02", &body).unwrap(),
            "vless://x@a.example:443#A"
        );
    }
}
