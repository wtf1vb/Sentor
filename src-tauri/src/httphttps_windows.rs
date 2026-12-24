// Changes are limited to this capture's CA and its per-user logon task.
use base64::Engine;
use sha1::{Digest, Sha1};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Security::Cryptography::UI::{
    CryptUIWizImport, CRYPTUI_WIZ_IMPORT_ALLOW_CERT, CRYPTUI_WIZ_IMPORT_NO_CHANGE_DEST_STORE,
    CRYPTUI_WIZ_IMPORT_SRC_INFO, CRYPTUI_WIZ_IMPORT_SRC_INFO_0, CRYPTUI_WIZ_IMPORT_SUBJECT_CERT_CONTEXT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_YESNO,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

pub struct Job(HANDLE);
// The worker exclusively owns this handle; it is never shared with another thread.
unsafe impl Send for Job {}

impl Job {
    pub fn attach(child: &std::process::Child) -> Result<Self, String> {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let job = Self(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(handle, JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32) == 0
                || AssignProcessToJobObject(handle, child.as_raw_handle().cast()) == 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(job)
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) { unsafe { CloseHandle(self.0); } }
}

pub fn powershell(body: &str) -> Result<String, String> {
    powershell_timeout(body, Duration::from_secs(40))
}

// Полный путь: поиск powershell.exe через PATH/текущий каталог позволял бы
// подменить бинарник (эти вызовы часто идут с повышенными правами).
fn powershell_exe() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
}

fn powershell_timeout(body: &str, timeout: Duration) -> Result<String, String> {
    let script = format!(r#"$ErrorActionPreference='Stop'
        $ProgressPreference='SilentlyContinue'
        [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
        try {{ {body} }} catch {{
            [Console]::Error.Write($_.Exception.Message)
            exit 1
        }}"#);
    let encoded = base64::engine::general_purpose::STANDARD.encode(
        script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
    let mut child = Command::new(powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .creation_flags(0x08000000).stdin(Stdio::null())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let output = child.stdout.take().unwrap();
    let errors = child.stderr.take().unwrap();
    let read = |stream: Box<dyn Read + Send>| std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // Drain the entire pipe, but retain only a bounded amount of output.
        let mut stream = stream;
        let mut chunk = [0; 4096];
        while let Ok(count) = stream.read(&mut chunk) {
            if count == 0 { break; }
            let keep = count.min(16384usize.saturating_sub(bytes.len()));
            bytes.extend_from_slice(&chunk[..keep]);
        }
        bytes
    });
    let stdout = read(Box::new(output));
    let stderr = read(Box::new(errors));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(match result {
                    Err(error) => error.to_string(),
                    _ => "Истекло время настройки HTTPS в Windows".into(),
                });
            }
        }
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    if !status?.success() {
        return Err(String::from_utf8_lossy(&stderr).trim().chars().take(1024).collect());
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

fn literal(path: &Path) -> String { path.to_string_lossy().replace('\'', "''") }

pub fn protect_directory(path: &Path) -> Result<(), String> {
    powershell(&format!(r#"
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        foreach($identity in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {{
            $rule=[Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }}
        [IO.DirectoryInfo]::new('{}').SetAccessControl($acl)
        [Console]::Write('OK')"#, literal(path))).map(|_| ())
}

pub struct Certificate {
    pub thumbprint: String,
    pub installed: bool,
    pub already_installed: bool,
}

struct CertificateContext(*const CERT_CONTEXT);
impl Drop for CertificateContext {
    fn drop(&mut self) { unsafe { CertFreeCertificateContext(self.0); } }
}

struct RootStore(HCERTSTORE);
impl RootStore {
    fn open(readonly: bool) -> Result<Self, String> {
        let name: Vec<_> = "Root\0".encode_utf16().collect();
        let flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG
            | if readonly { CERT_STORE_READONLY_FLAG } else { 0 };
        let store = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.as_ptr().cast()) };
        if store.is_null() { return Err(format!("Не удалось открыть хранилище сертификатов текущего пользователя: {}", std::io::Error::last_os_error())); }
        Ok(Self(store))
    }

    fn find(&self, certificate: &CertificateContext) -> Option<CertificateContext> {
        let found = unsafe { CertFindCertificateInStore(self.0, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, CERT_FIND_EXISTING, certificate.0.cast(), std::ptr::null()) };
        (!found.is_null()).then_some(CertificateContext(found))
    }
}
impl Drop for RootStore {
    fn drop(&mut self) { unsafe { CertCloseStore(self.0, 0); } }
}

fn load_certificate(path: &Path, expected: &str) -> Result<(CertificateContext, String), String> {
    if !expected.is_empty() && (expected.len() != 40 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return Err("Некорректный отпечаток сертификата HTTPS".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Не удалось прочитать сертификат HTTPS: {e}"))?;
    if bytes.len() > 65536 { return Err("Слишком большой сертификат HTTPS".into()); }
    let text = std::str::from_utf8(&bytes).map_err(|_| "Некорректный формат сертификата HTTPS")?;
    let payload = text.strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|text| text.trim_end().strip_suffix("-----END CERTIFICATE-----"))
        .ok_or("Некорректный формат сертификата HTTPS")?;
    let encoded: String = payload.chars().filter(|character| !character.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(encoded)
        .map_err(|e| format!("Некорректный сертификат HTTPS: {e}"))?;
    let context = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if context.is_null() { return Err(format!("Windows не прочитала сертификат HTTPS: {}", std::io::Error::last_os_error())); }
    let context = CertificateContext(context);
    let thumbprint = format!("{:X}", Sha1::digest(&der));
    if !expected.is_empty() && !expected.eq_ignore_ascii_case(&thumbprint) {
        return Err("Сертификат HTTPS отличается от сохранённого; повтори настройку HTTPS".into());
    }
    Ok((context, thumbprint))
}

pub fn certificate(path: &Path, action: &str, expected: &str) -> Result<Certificate, String> {
    certificate_with_parent(path, action, expected, 0)
}

pub fn certificate_with_parent(path: &Path, action: &str, expected: &str, parent: usize) -> Result<Certificate, String> {
    if !matches!(action, "check" | "install" | "remove") { return Err("Некорректная настройка сертификата HTTPS".into()); }
    let (context, thumbprint) = load_certificate(path, expected)?;
    let already_installed = RootStore::open(true)?.find(&context).is_some();
    let wide = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    if action == "install" && !already_installed {
        let store = RootStore::open(false)?;
        let title = wide("Sentor — сертификат HTTPS");
        let password = [0u16];
        let source = CRYPTUI_WIZ_IMPORT_SRC_INFO {
            dwSize: std::mem::size_of::<CRYPTUI_WIZ_IMPORT_SRC_INFO>() as u32,
            dwSubjectChoice: CRYPTUI_WIZ_IMPORT_SUBJECT_CERT_CONTEXT,
            Anonymous: CRYPTUI_WIZ_IMPORT_SRC_INFO_0 { pCertContext: context.0 },
            dwFlags: 0, pwszPassword: password.as_ptr(),
        };
        // An owned, visible Windows wizard handles user consent. Never launch it
        // from a hidden PowerShell process or expire while the user is reading it.
        let imported = unsafe { CryptUIWizImport(CRYPTUI_WIZ_IMPORT_ALLOW_CERT | CRYPTUI_WIZ_IMPORT_NO_CHANGE_DEST_STORE,
            parent as HWND, title.as_ptr(), &source, store.0) };
        let import_error = std::io::Error::last_os_error();
        if imported == 0 && RootStore::open(true)?.find(&context).is_none() {
            return Err(format!("Установка сертификата HTTPS не завершена. Нажми «Включить HTTPS» и заверши мастер Windows. {import_error}"));
        }
    } else if action == "remove" && already_installed {
        let title = wide("Sentor — удаление сертификата HTTPS");
        let message = wide(&format!("Удалить локальный сертификат HTTPS Sentor из доверенных корневых сертификатов текущего пользователя?\n\nОтпечаток: {thumbprint}\n\nHTTPS-захват будет выключен."));
        if unsafe { MessageBoxW(parent as HWND, message.as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND) } != IDYES {
            return Err("Удаление сертификата HTTPS отменено".into());
        }
        let store = RootStore::open(false)?;
        if let Some(found) = store.find(&context) {
            let raw = found.0;
            // CertDeleteCertificateFromStore consumes this reference, including on error.
            std::mem::forget(found);
            if unsafe { CertDeleteCertificateFromStore(raw) } == 0 {
                return Err(format!("Windows не удалила сертификат HTTPS: {}", std::io::Error::last_os_error()));
            }
        }
    }
    let installed = RootStore::open(true)?.find(&context).is_some();
    Ok(Certificate { thumbprint, installed, already_installed })
}

pub fn autostart(enable: bool, executable: &Path, diagnostic: bool) -> Result<(), String> {
    let name_prefix = if diagnostic { "Sentor-Https-Diagnostic-" } else { "Sentor-Https-" };
    powershell(&format!(r#"
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        $name='{name_prefix}'+$identity.User.Value
        $owner='ru.sentor.https-autostart.v1'
        $old=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if($old -and $old.Description -ne $owner) {{ throw 'Имя задачи автозапуска занято другой программой' }}
        if(${enable}) {{
            $action=New-ScheduledTaskAction -Execute '{executable}' -Argument '--background'
            $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
            $principal=New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
            $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
            Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $owner -Force | Out-Null
        }} elseif($old) {{ Unregister-ScheduledTask -TaskName $name -Confirm:$false }}
        [Console]::Write('OK')"#, enable=if enable {"true"} else {"false"}, executable=literal(executable)))
        .map(|_| ())
}
