// Разрешение raw-захвата меняется только по явному действию во вкладке HTTP.
// Правило привязано к текущему EXE; повторный вызов и удаление затрагивают
// только правило этой функции с проверенной группой владельца.
use base64::Engine;
use sha2::{Digest, Sha256};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static CHANGE_LOCK: Mutex<()> = Mutex::new(());
const RULE_GROUP: &str = "ru.sentor.http-capture.v1";

pub fn configure(allow: bool) -> Result<String, String> {
    let _guard = CHANGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let executable = executable.to_string_lossy();
    let digest = Sha256::digest(executable.to_lowercase().as_bytes());
    let rule_name = format!("Sentor.HttpCapture.{digest:x}");
    let program = executable.replace('\'', "''");
    let action = if allow {
        // Protocol Any нужен raw-сокету IPPROTO_IP. Правило не открывает
        // доступ другим программам; общий режим брандмауэра не меняется.
        r#"
        if ($existing.Count -gt 0) { $existing | Remove-NetFirewallRule }
        New-NetFirewallRule -Name $name -DisplayName 'Sentor HTTP capture' `
            -Group $group -Description 'Inbound packet copies for Sentor HTTP monitoring' `
            -Direction Inbound -Action Allow -Program $program -Protocol Any `
            -Profile Any -EdgeTraversalPolicy Block -Enabled True | Out-Null
        "#
    } else {
        "if ($existing.Count -gt 0) { $existing | Remove-NetFirewallRule }"
    };
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        try {{
            $program = '{program}'
            $name = '{rule_name}'
            $group = '{RULE_GROUP}'
            $existing = @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)
            foreach ($rule in $existing) {{
                if ($rule.Group -ne $group) {{ throw 'Rule name belongs to another configuration' }}
            }}
            {action}
            [Console]::Write('SENTOR_HTTP_FIREWALL_OK')
        }} catch {{
            $message = $_.Exception.Message
            [Console]::Error.Write($message.Substring(0, [Math]::Min(1024, $message.Length)))
            exit 1
        }}"#
    );
    let utf16: Vec<_> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Не удалось запустить настройку брандмауэра: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match result {
                    Err(error) => format!("Не удалось проверить настройку брандмауэра: {error}"),
                    _ => "Истекло время настройки брандмауэра. Проверь правило Sentor HTTP capture в параметрах Windows.".into(),
                });
            }
        }
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success()
        || String::from_utf8_lossy(&output.stdout).trim() != "SENTOR_HTTP_FIREWALL_OK"
    {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Не удалось настроить брандмауэр. Нужны права администратора. {}",
            error.trim()
        ));
    }
    Ok(if allow {
        "Входящий захват разрешён текущему sentor.exe во всех сетях. Создай новое HTTP-соединение для проверки."
    } else {
        "Разрешение захвата для текущего sentor.exe удалено из брандмауэра."
    }
    .into())
}
