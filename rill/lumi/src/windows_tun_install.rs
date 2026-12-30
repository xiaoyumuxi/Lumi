//! The app is per-user, not an elevation boundary. Only the OS PowerShell host
//! receives runas. No script, module, PATH lookup or program from the bundle
//! runs elevated. The installer below is compiled into the core. Signed builds
//! pin the release certificate; unsigned builds skip only the publisher
//! signature checks and keep the path, SID, session, ACL and digest checks.

use base64::{Engine, engine::general_purpose::STANDARD};

#[cfg(windows)]
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
};
#[cfg(windows)]
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::{Authorization::ConvertSidToStringSidW, Cryptography::*, WinTrust::*, *},
        Storage::FileSystem::*,
        System::{Registry::*, SystemInformation::GetSystemDirectoryW, Threading::*},
        UI::Shell::*,
    },
    core::w,
};

const VENDOR: &str = "DF98E075A012ED8C86FBCF14854B8F9555CB3D45";
const HELPER: &str = "lumi-tun-helper.exe";
const DLL: &str = r"wintun\amd64\wintun.dll";

// Use the same certificate selector as both release builders, captured at
// compile time. Never derive expected identity from a file next to the app.
// Unsigned builds carry no pin: publisher checks are skipped and the path,
// SID, session, ACL and digest checks below are the remaining authorization.
fn publisher(value: Option<&str>) -> Result<Option<String>, String> {
    let pin = value.unwrap_or_default().trim();
    if pin.is_empty() {
        return Ok(None);
    }
    if pin.len() != 40
        || !pin.bytes().all(|c| c.is_ascii_hexdigit())
        || pin.eq_ignore_ascii_case(VENDOR)
    {
        return Err("当前构建的 Lumi 发布证书配置无效，无法一键安装".into());
    }
    Ok(Some(pin.to_ascii_uppercase()))
}

#[cfg(windows)]
pub(super) fn unsigned() -> bool {
    matches!(publisher(option_env!("LUMI_WIN_THUMBPRINT")), Ok(None))
}

// Authenticode alone also accepts the launcher, UI and worker signed by the
// same publisher. Require the helper ABI and SCM imports in the PE sections,
// not in an unsigned certificate-table overlay. Unsigned builds have no
// certificate table, so sections are bounded by the end of the file instead.
fn helper_image(bytes: &[u8], version: &str, signed: bool) -> Option<()> {
    let word = |pos| Some(u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize);
    let dword = |pos| Some(u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize);
    let pe = dword(60)?;
    if bytes.get(..2)? != b"MZ"
        || bytes.get(pe..pe + 6)? != b"PE\0\0\x64\x86"
        || word(pe + 22)? & 0x2002 != 2
        || word(pe + 24)? != 0x20b
    {
        return None;
    }
    let table = pe + 24 + word(pe + 20)?;
    let cert = dword(pe + 24 + 112 + 4 * 8)?;
    let limit = if signed {
        if cert > bytes.len() {
            return None;
        }
        cert
    } else {
        bytes.len()
    };
    let mut markers = [version, "WintunCreateAdapter"];
    // Check actual named imports, not just strings (the core itself embeds
    // these names). PE32+ import descriptors and thunks contain RVAs.
    let imports = dword(pe + 24 + 112 + 8)?;
    let count = word(pe + 6)?;
    if !(1..=96).contains(&count) || table + count * 40 > limit {
        return None;
    }
    for n in 0..count {
        let row = table + n * 40;
        let start = dword(row + 20)?;
        let end = start + dword(row + 16)?;
        if end > limit {
            return None;
        }
        let section = bytes.get(start..end)?;
        for marker in &mut markers {
            if !marker.is_empty()
                && section
                    .windows(marker.len())
                    .any(|w| w == marker.as_bytes())
            {
                *marker = "";
            }
        }
    }
    if markers.iter().any(|s| !s.is_empty()) {
        return None;
    }
    let offset = |rva: usize| {
        for n in 0..count {
            let row = table + n * 40;
            let base = dword(row + 12)?;
            if rva >= base && rva - base < dword(row + 16)? {
                return Some(dword(row + 20)? + (rva - base));
            }
        }
        None
    };
    let mut descriptor = offset(imports)?;
    let mut dispatcher = false;
    let mut handler = false;
    for _ in 0..256 {
        let original = dword(descriptor)?;
        let first = dword(descriptor + 16)?;
        if first == 0 {
            break;
        }
        let mut thunk = offset(if original == 0 { first } else { original })?;
        for _ in 0..4096 {
            let name = dword(thunk)?;
            let high = dword(thunk + 4)?;
            if high == 0 && name == 0 {
                break;
            }
            if high == 0 {
                let entry = bytes.get(offset(name)? + 2..limit)?;
                dispatcher |= entry.starts_with(b"StartServiceCtrlDispatcherW\0");
                handler |= entry.starts_with(b"RegisterServiceCtrlHandlerExW\0");
                if dispatcher && handler {
                    return Some(());
                }
            }
            thunk += 8;
        }
        descriptor += 20;
    }
    None
}

#[cfg(windows)]
fn last_error() -> String {
    io::Error::last_os_error().to_string()
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

#[cfg(any(windows, test))]
fn check_consent(setting: &str, value: u32) -> Result<(), String> {
    match (setting, value) {
        ("EnableLUA", 1) | ("ConsentPromptBehaviorAdmin", 1..=5) => Ok(()),
        ("EnableLUA", 0) => Err("Windows UAC 已关闭。请启用 UAC 后再授权安装 TUN 服务。".into()),
        ("ConsentPromptBehaviorAdmin", 0) => Err(
            "Windows 管理员提升设置为「无需提示」。请让管理员恢复 UAC 确认提示后再授权安装 TUN 服务。".into(),
        ),
        _ => Err(format!("无法识别 Windows UAC 策略 {setting}，不能确认管理员授权方式")),
    }
}

#[cfg(windows)]
fn caller() -> Result<String, String> {
    // Capture TokenUser BEFORE elevation, not the account entered at the
    // credential prompt. Reject already elevated and auto-consent contexts.
    unsafe {
        let mut raw = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(last_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut size = 0;
        let mut elevation = TOKEN_ELEVATION::default();
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) == 0
            || elevation.TokenIsElevated != 0
        {
            return Err("请以普通桌面用户运行 Lumi 并通过 UAC 授权".into());
        }
        for (key, setting) in [
            (w!("EnableLUA"), "EnableLUA"),
            (
                w!("ConsentPromptBehaviorAdmin"),
                "ConsentPromptBehaviorAdmin",
            ),
        ] {
            let mut value = 0u32;
            let mut len = 4;
            if RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"),
                key,
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&raw mut value).cast(),
                &mut len,
            ) != ERROR_SUCCESS
            {
                return Err(format!(
                    "无法读取 Windows UAC 策略 {setting}，不能确认管理员授权方式"
                ));
            }
            check_consent(setting, value)?;
        }
        // TOKEN_USER followed by a variable-length SID, pointer-aligned.
        let mut data = [0usize; 32];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut size,
        ) == 0
        {
            return Err(last_error());
        }
        let user = &*data.as_ptr().cast::<TOKEN_USER>();
        let mut text = ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(last_error());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        if !lumi_tun_helper::windows_user_sid(&sid) {
            return Err("不支持此桌面用户 SID".into());
        }
        Ok(sid)
    }
}

#[cfg(windows)]
fn system_host() -> Result<(PathBuf, PathBuf), String> {
    let mut buf = [0u16; 512];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() || !cfg!(target_arch = "x86_64") {
        return Err("需要 Windows x64 系统目录".into());
    }
    let dir = PathBuf::from(String::from_utf16(&buf[..n]).map_err(|_| "系统目录无效")?);
    let host = dir.join(r"WindowsPowerShell\v1.0\powershell.exe");
    if !host.is_file() {
        return Err("缺少系统 Windows PowerShell".into());
    }
    Ok((dir, host))
}

#[cfg(windows)]
pub(super) fn helper_path() -> Option<PathBuf> {
    let file = std::env::current_exe().ok()?.parent()?.join(HELPER);
    file.is_file().then_some(file)
}

#[cfg(windows)]
fn verify(file: &File, path: &Path, expected: &str) -> Result<(), String> {
    use std::io::Seek;
    let mut stream = file;
    stream.rewind().map_err(|e| e.to_string())?;
    let name = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: file and filename stay alive through CLOSE. Take the leaf of
    // the actual verified signer, not an arbitrary cert from the PKCS#7 bag.
    let valid = unsafe {
        let trusted = WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) == 0;
        let matches = || -> Option<bool> {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            provider.as_ref()?;
            let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            signer.as_ref()?;
            let leaf = WTHelperGetProvCertFromChain(signer, 0)
                .as_ref()?
                .pCert
                .as_ref()?;
            let mut hash = [0u8; 20];
            let mut size = 20;
            Some(
                CertGetCertificateContextProperty(
                    leaf,
                    CERT_SHA1_HASH_PROP_ID,
                    hash.as_mut_ptr().cast(),
                    &mut size,
                ) != 0
                    && size == 20
                    && hex(&hash).eq_ignore_ascii_case(expected),
            )
        };
        let result = trusted && matches() == Some(true);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data);
        result
    };
    if valid {
        Ok(())
    } else {
        Err(format!("签名或发布者不可信: {}", path.display()))
    }
}

#[cfg(windows)]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn sha256(bytes: &[u8]) -> Result<String, String> {
    let mut hash = [0u8; 32];
    if unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            ptr::null(),
            0,
            bytes.as_ptr(),
            bytes.len() as u32,
            hash.as_mut_ptr(),
            32,
        )
    } != 0
    {
        return Err("无法校验 TUN 文件 SHA-256".into());
    }
    Ok(hex(&hash))
}

#[cfg(windows)]
struct Bundle {
    root: String,
    publisher: Option<String>,
    sid: String,
    // Deny path replacement from before verification until PowerShell exits.
    locks: Vec<File>,
    helper_hash: String,
}

#[cfg(windows)]
impl Bundle {
    fn lock(&mut self, path: &Path, dir: bool) -> Result<(), String> {
        let file = OpenOptions::new()
            .access_mode(if dir {
                FILE_READ_ATTRIBUTES
            } else {
                GENERIC_READ
            })
            .share_mode(if dir {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            } else {
                FILE_SHARE_READ
            })
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .map_err(|e| format!("无法锁定 {}: {e}", path.display()))?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != dir
            || (!dir && info.nNumberOfLinks != 1)
        {
            return Err(format!("拒绝不可信路径: {}", path.display()));
        }
        self.locks.push(file);
        Ok(())
    }

    fn open(install: bool) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let root = exe.parent().ok_or("应用目录无效")?;
        let mut bundle = Self {
            root: root.to_str().ok_or("应用路径无效")?.to_owned(),
            sid: caller()?,
            publisher: publisher(option_env!("LUMI_WIN_THUMBPRINT"))?,
            helper_hash: String::new(),
            locks: Vec::new(),
        };
        if !matches!(root.components().next(), Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
            || unsafe { GetDriveTypeW(wide(root.ancestors().last().unwrap()).as_ptr()) } != 3
            || !exe
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case("lumi-core.exe"))
        {
            return Err("需要本地磁盘上的 Lumi 正式安装包".into());
        }
        for dir in root
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .skip(1)
        {
            bundle.lock(dir, true)?;
        }
        bundle.lock(&exe, false)?;
        if let Some(pin) = &bundle.publisher {
            verify(bundle.locks.last().unwrap(), &exe, pin)?;
        }
        if !install {
            return Ok(bundle);
        }
        bundle.lock(&root.join("wintun"), true)?;
        bundle.lock(&root.join(r"wintun\amd64"), true)?;
        for (name, limit) in [(DLL, 4 << 20), (HELPER, 64 << 20)] {
            let path = root.join(name);
            bundle.lock(&path, false)?;
            let mut file = bundle.locks.last().unwrap();
            let mut bytes = Vec::new();
            (&mut file)
                .take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > limit {
                return Err("TUN 文件过大".into());
            }
            let hash = sha256(&bytes)?;
            if name == DLL {
                if hash != lumi_tun_helper::WINTUN_AMD64_SHA256 {
                    return Err("官方 Wintun SHA-256 不匹配".into());
                }
                verify(file, &path, VENDOR)?;
            } else {
                let signed = bundle.publisher.is_some();
                if let Some(pin) = &bundle.publisher {
                    verify(file, &path, pin)?;
                }
                helper_image(&bytes, lumi_tun_helper::HELPER_VERSION, signed)
                    .ok_or("不是匹配的 Lumi TUN 服务程序")?;
                bundle.helper_hash = hash;
            }
        }
        Ok(bundle)
    }
}

#[cfg(windows)]
pub(super) fn available() -> Result<(), String> {
    // Status is polled frequently. Cache only the UI hint; never reuse this
    // result or any of its file handles/paths to authorize an operation.
    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };
    type Hint = (Instant, Result<(), String>);
    static CACHE: Mutex<Option<Hint>> = Mutex::new(None);
    let mut cache = CACHE.lock().map_err(|_| "无法读取 TUN 安装状态")?;
    if let Some((at, result)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(30)
    {
        return result.clone();
    }
    let result = system_host().and_then(|_| Bundle::open(true)).map(drop);
    *cache = Some((Instant::now(), result.clone()));
    result
}

fn command(
    root: &str,
    sid: &str,
    publisher: &str,
    helper: &str,
    dll: &str,
) -> Result<String, String> {
    let source = STANDARD.encode(root.as_bytes());
    let build = serde_json::from_str::<serde_json::Value>(include_str!("../../../nsh.json"))
        .ok()
        .and_then(|cfg| cfg["build"].as_u64())
        .ok_or("无效的 Lumi 构建版本")?;
    let pid = std::process::id();
    let script = format!(
        "$callerId={pid};$source='{source}';$sid='{sid}';$publisher='{publisher}';$helper='{helper}';$dll='{dll}';$vendor='{VENDOR}';$build={build}\n{INSTALLER}"
    );
    let encoded = STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let args = format!("-NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}");
    if args.len() > 32000 {
        return Err("Windows 安装参数过长".into());
    }
    Ok(args)
}

#[cfg(windows)]
pub(super) fn reserve() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    static ADMIN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ADMIN.try_lock().map_err(|_| "TUN 服务操作正在进行".into())
}

#[cfg(windows)]
pub(super) fn run(install: bool) -> Result<(), String> {
    let _guard = reserve()?;
    if super::service_pid().is_some_and(|pid| pid != 0) {
        // A previous release can have a different helper version. Still
        // require an authenticated, explicitly idle health reply before UAC.
        let health = super::platform_request("GET", "/health", None)?;
        if health["service"] != super::WINDOWS_SERVICE
            || health["active"] != false
            || health["pending"] != false
        {
            return Err("请先关闭正在使用或准备中的 TUN，再管理系统服务".into());
        }
    }
    let (dir, host) = system_host()?;
    let bundle = Bundle::open(install)?;
    let params = command(
        &bundle.root,
        &bundle.sid,
        bundle.publisher.as_deref().unwrap_or(""),
        &bundle.helper_hash,
        lumi_tun_helper::WINTUN_AMD64_SHA256,
    )?;
    let (host, dir, args) = (wide(&host), wide(&dir), wide(Path::new(&params)));
    let mut exec = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: host.as_ptr(),
        lpDirectory: dir.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    // No pre-stop and no fallback on cancellation. Keep the source locks
    // even if the outer HTTP request times out while UAC is pending.
    let mut exit = 1;
    unsafe {
        if ShellExecuteExW(&mut exec) == 0 {
            let err = io::Error::last_os_error();
            return Err(if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "已取消 Windows 管理员授权".into()
            } else {
                format!("无法请求 Windows 管理员授权: {err}")
            });
        }
        if exec.hProcess.is_null() {
            return Err("未获得管理员安装进程".into());
        }
        let process = OwnedHandle::from_raw_handle(exec.hProcess);
        if WaitForSingleObject(process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(process.as_raw_handle(), &mut exit) == 0
        {
            return Err(last_error());
        }
    }
    match exit {
        0 => Ok(()),
        10 => Err("Windows TUN 目录、文件签名或服务归属校验失败".into()),
        11 => Err("不能降级或替换同版本的 TUN 服务".into()),
        12 => Err("Windows TUN 服务安装或卸载失败，请检查系统服务状态".into()),
        _ => Err(format!("管理员操作未完成，请检查系统策略 (退出码 {exit})")),
    }
}

const INSTALLER: &str = r##"
# Embedded at compile time; never read a script or execute a helper from the app directory.
$ErrorActionPreference = 'Stop'
$env:PSModulePath = $PSHOME + '\Modules'
$env:Path = [Environment]::SystemDirectory
$code = 10
$name = 'LumiTunService'
$parent = 'C:\Program Files'
$dir = "$parent\LumiTun"
$exe = 'lumi-tun-helper.exe'
$image = '"' + $dir + '\' + $exe + '" --service ' + $sid
$manifest = 'lumi-tun.owner'
$sc = [Environment]::SystemDirectory + '\sc.exe'
$admin = 'S-1-5-32-544'
$trusted = @($admin,'S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$timeout = [TimeSpan]::FromSeconds(12)

function CheckPath($path, $folder) {
    $attrs = [IO.File]::GetAttributes($path)
    if (($attrs -band 0x400) -or ([bool]($attrs -band 16) -ne $folder)) { throw 'Invalid path' }
    $acl = if ($folder) { [IO.Directory]::GetAccessControl($path) } else { [IO.File]::GetAccessControl($path) }
    CheckAcl $acl 0x500D0156
    if (!$folder -and (Get-Item -LiteralPath $path -Force).LinkType) { throw 'Linked file' }
}
function CheckAcl($acl, $mask) {
    $type = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($type).Value -notin $trusted) { throw 'Invalid owner' }
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($null -eq $raw.DiscretionaryAcl) { throw 'Null DACL' }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'Unknown ACE' }
        # Windows PowerShell 5.1 cannot apply -band directly to the byte-backed AceFlags enum.
        if ($ace.AceType -eq 'AccessAllowed' -and !([int]$ace.AceFlags -band 8) -and
            ($ace.AccessMask -band $mask) -and $ace.SecurityIdentifier.Value -notin $trusted) {
            throw 'Untrusted writer'
        }
    }
}
function Verify($path, $pin, $hash) {
    CheckPath $path $false
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw 'Invalid digest' }
    if ($pin) {
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
            $sig.SignerCertificate.Thumbprint -ne $pin) { throw 'Invalid signature' }
    }
}
function CheckBundle($path) {
    CheckPath $path $true
    foreach ($item in [IO.Directory]::GetFileSystemEntries($path)) {
        if (@($exe,'wintun.dll',$manifest) -cnotcontains [IO.Path]::GetFileName($item)) { throw 'Foreign file' }
    }
    CheckPath "$path\$manifest" $false
    $text = [IO.File]::ReadAllText("$path\$manifest")
    if ($text -cnotmatch '\Aio\.github\.xiaoyumuxi\.lumi;([^;]+);([0-9]+);([a-f0-9]{64})\z' -or $Matches[1] -cne $sid) { throw 'Foreign install' }
    $oldBuild = [long]$Matches[2]
    $oldHash = $Matches[3]
    Verify "$path\$exe" $publisher $oldHash
    Verify "$path\wintun.dll" $vendor $dll
    return @($oldBuild,$oldHash)
}
function RemoveBundle($path) {
    foreach ($file in @($exe,'wintun.dll',$manifest)) { [IO.File]::Delete("$path\$file") }
    [IO.Directory]::Delete($path,$false)
}
function NewBundle($path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [void][IO.Directory]::CreateDirectory($path,$acl)
    CheckPath $path $true
    $fileAcl = [Security.AccessControl.FileSecurity]::new()
    $fileAcl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    foreach ($file in @($exe,'wintun.dll',$manifest)) {
        $out = [IO.File]::Open("$path\$file",'CreateNew','Write','None')
        try {
            if ($file -eq $manifest) {
                $bytes = [Text.Encoding]::UTF8.GetBytes("io.github.xiaoyumuxi.lumi;$sid;$build;$helper")
                $out.Write($bytes,0,$bytes.Length)
            } else {
                $src = if ($file -eq $exe) { "$root\$exe" } else { "$root\wintun\amd64\wintun.dll" }
                $stream = [IO.File]::Open($src,'Open','Read','Read')
                try { $stream.CopyTo($out) } finally { $stream.Dispose() }
            }
        } finally { $out.Dispose() }
        [IO.File]::SetAccessControl("$path\$file",$fileAcl)
    }
    [void](CheckBundle $path)
}
function OwnService {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$name")
    if (!$key) { return $null }
    try {
        CheckAcl ($key.GetAccessControl()) 0x500D0026
        if ($key.GetValue('ImagePath',$null,'DoNotExpandEnvironmentNames') -cne $image -or
            $key.GetValue('ObjectName') -ne 'LocalSystem' -or $key.GetValue('Type') -ne 16 -or
            $key.GetValue('Start') -ne 3) { throw 'Foreign service' }
    } finally { $key.Dispose() }
    $svc = Get-Service -Name $name
    if ($svc.Status -notin @('Stopped','Running') -or $svc.DependentServices.Count) { throw 'Service busy' }
    return $svc
}
function StartHelper($svc) {
    $svc.Start()
    $svc.WaitForStatus('Running',$timeout)
}
function StopHelper($svc) {
    $svc.Stop()
    $svc.WaitForStatus('Stopped',$timeout)
    if ([Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$name",'ImagePath','') -cne $image) { throw 'Service changed' }
}
function DeleteHelper($svc) {
    $svc.Refresh()
    if ($svc.Status -ne 'Stopped') { throw 'Not stopped' }
    $svc.Dispose()
    & $sc delete $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM delete failed' }
}
function Deploy {
    # Authenticate the live requester, including over-the-shoulder UAC where
    # the elevated identity is deliberately NOT the named pipe beneficiary.
    $caller = Get-WmiObject -Class Win32_Process -Filter "ProcessId=$callerId"
    $owner = $caller.GetOwnerSid()
    $root = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($source))
    $core = "$root\lumi-core.exe"
    if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $sid -or
        $caller.ExecutablePath -ne $core -or $caller.SessionId -ne [Diagnostics.Process]::GetCurrentProcess().SessionId) { throw 'Invalid caller' }
    if ($publisher) {
        $signature = Get-AuthenticodeSignature -LiteralPath $core
        if ($signature.Status -ne 'Valid' -or !$signature.TimeStamperCertificate -or
            $signature.SignerCertificate.Thumbprint -ne $publisher) { throw 'Invalid caller signature' }
    }
    $windows = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion','CurrentBuildNumber',0)
    if ($sid -cnotmatch '\AS-1-5-21-([0-9]+-){3}[0-9]+\z' -or
        [Environment]::GetFolderPath('ProgramFiles') -ne $parent -or
        ![Environment]::Is64BitProcess -or [int]$windows -lt 19041) { throw 'Unsupported' }
    CheckPath $parent $true
    $svc = OwnService
    $exists = [IO.Directory]::GetFileSystemEntries($parent,'LumiTun').Length -ne 0
    if ($exists) { $oldBuild,$oldHash = CheckBundle $dir }
    elseif ($svc) { throw 'Missing managed installation' }
    elseif (!$helper) { return }
    $running = $svc -and $svc.Status -eq 'Running'
    $same = $exists -and $oldHash -eq $helper -and $oldBuild -eq $build
    if ($helper -and $exists -and ($build -lt $oldBuild -or (!$same -and $build -eq $oldBuild))) {
        $script:code = 11
        throw 'Rollback refused'
    }
    $stage = "$parent\LumiTun.stage." + [Guid]::NewGuid().ToString('N')
    $backup = "$parent\LumiTun.old." + [Guid]::NewGuid().ToString('N')
    $saved = $placed = $created = $staged = $stopped = $false
    try {
        if ($helper -and !$same) {
            $staged = $true
            NewBundle $stage
        }
        $script:code = 12
        if (!$same -and $running) { StopHelper $svc; $stopped = $true }
        if (!$same -and $exists) {
            [IO.Directory]::Move($dir,$backup)
            $saved = $true
        }
        if ($helper) {
            if (!$same) {
                [IO.Directory]::Move($stage,$dir)
                $placed = $true
                [void](CheckBundle $dir)
            }
            if (!$svc) {
                New-Service -Name $name -BinaryPathName $image -StartupType Manual | Out-Null
                $created = $true
                $svc = Get-Service -Name $name
            }
            if (!$same -or !$running) { StartHelper $svc }
        } elseif ($svc) { DeleteHelper $svc }
    } catch {
        if ($placed -and $svc) {
            $svc.Refresh()
            if ($svc.Status -eq 'Running') { StopHelper $svc }
        }
        if ($created) { DeleteHelper $svc }
        if ($placed) { [IO.Directory]::Move($dir,$stage) }
        if ($saved) { [IO.Directory]::Move($backup,$dir) }
        if ($stopped) { StartHelper (OwnService) }
        throw
    } finally {
        if ($staged -and [IO.Directory]::Exists($stage)) { RemoveBundle $stage }
        if ($svc) { $svc.Dispose() }
    }
    if ($saved) { RemoveBundle $backup }
}
try {
    $gate = [Threading.Mutex]::new($false,'Global\LumiTunService.Install')
    if (!$gate.WaitOne(0)) { throw 'Busy' }
    try { Deploy } finally { $gate.ReleaseMutex(); $gate.Dispose() }
    exit 0
} catch { exit $code }
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uac_requires_explicit_consent() {
        let lua = "EnableLUA";
        let admin = "ConsentPromptBehaviorAdmin";
        assert!(check_consent(lua, 0).unwrap_err().contains("已关闭"));
        assert!(check_consent(admin, 0).unwrap_err().contains("无需提示"));
        assert!(check_consent(lua, 1).is_ok());
        for policy in 1..=5 {
            assert!(check_consent(admin, policy).is_ok());
        }
        assert!(check_consent(lua, 2).is_err());
        assert!(check_consent(admin, 6).is_err());
    }

    #[test]
    fn release_identity_is_optional() {
        assert_eq!(VENDOR.len(), 40);
        assert_eq!(publisher(None).unwrap(), None);
        assert_eq!(publisher(Some("  ")).unwrap(), None);
        for invalid in [Some("Valid"), Some(VENDOR), Some(&"x".repeat(40))] {
            assert!(publisher(invalid).is_err());
        }
        assert_eq!(
            publisher(Some(&"ab".repeat(20))).unwrap(),
            Some("AB".repeat(20))
        );
    }

    #[test]
    fn rejects_wrong_image_or_unsigned_overlay() {
        let mut data = [0u8; 768];
        data[..2].copy_from_slice(b"MZ");
        data[60] = 64;
        data[64..70].copy_from_slice(b"PE\0\0\x64\x86");
        data[70] = 1;
        data[84] = 240;
        data[86] = 2;
        data[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        data[232..236].copy_from_slice(&640u32.to_le_bytes());
        data[344..348].copy_from_slice(&256u32.to_le_bytes());
        data[348..352].copy_from_slice(&384u32.to_le_bytes());
        let markers = b"version StartServiceCtrlDispatcherW RegisterServiceCtrlHandlerExW WintunCreateAdapter";
        data[640..640 + markers.len()].copy_from_slice(markers);
        assert!(helper_image(&data, "version", true).is_none());
        data[384..384 + markers.len()].copy_from_slice(markers);
        // Even with all the strings present this is not yet a service image.
        assert!(helper_image(&data, "version", true).is_none());
        data[340..344].copy_from_slice(&384u32.to_le_bytes());
        data[208..212].copy_from_slice(&480u32.to_le_bytes());
        data[496..500].copy_from_slice(&520u32.to_le_bytes());
        data[520..524].copy_from_slice(&544u32.to_le_bytes());
        data[528..532].copy_from_slice(&584u32.to_le_bytes());
        let dispatcher = b"StartServiceCtrlDispatcherW\0";
        let handler = b"RegisterServiceCtrlHandlerExW\0";
        data[546..546 + dispatcher.len()].copy_from_slice(dispatcher);
        data[586..586 + handler.len()].copy_from_slice(handler);
        assert!(helper_image(&data, "version", true).is_some());
        assert!(helper_image(&data, "other", true).is_none());
        // Unsigned builds have no certificate table; sections may reach EOF.
        data[232..236].copy_from_slice(&0u32.to_le_bytes());
        data[344..348].copy_from_slice(&384u32.to_le_bytes());
        assert!(helper_image(&data, "version", true).is_none());
        assert!(helper_image(&data, "version", false).is_some());
        assert!(helper_image(&data, "other", false).is_none());
        data[68] = 0xaa;
        assert!(helper_image(&data, "version", false).is_none());
        assert!(helper_image(&data[..20], "version", false).is_none());
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn windows_powershell_checks_effective_acl_writers() {
        // Only run the production ACL predicate on in-memory descriptors. No UAC or disk edits.
        let (_, host) = system_host().unwrap();
        let start = INSTALLER.find("function CheckAcl(").unwrap();
        let end = INSTALLER.find("function Verify(").unwrap();
        let script = [
            "$ErrorActionPreference = 'Stop'\n$trusted = @('S-1-5-32-544','S-1-5-18')\n",
            &INSTALLER[start..end],
            r#"
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CIIO;FA;;;BU)(A;;FR;;;BU)')
CheckAcl $acl 0x500D0156
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;BA)(A;;FA;;;BU)')
try { CheckAcl $acl 0x500D0156 } catch {
    if ($_.Exception.Message -eq 'Untrusted writer') { exit 0 }
    throw
}
exit 1
"#,
        ]
        .concat();
        let result = std::process::Command::new(host)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn only_encoded_path_data_crosses_uac() {
        let dir = r"C:\Lumi's \u5B89\u88C5; $(throw 1)";
        let hash = "a".repeat(64);
        for payload in [hash.as_str(), ""] {
            let args =
                command(dir, "S-1-5-21-1-2-3-1001", &"B".repeat(40), payload, &hash).unwrap();
            let raw = STANDARD
                .decode(
                    args.strip_prefix("-NoLogo -NoProfile -NonInteractive -EncodedCommand ")
                        .unwrap(),
                )
                .unwrap();
            let (words, remainder) = raw.as_chunks::<2>();
            assert!(remainder.is_empty());
            let script = String::from_utf16(
                &words
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            assert!(!script.contains(dir));
            assert!(script.contains(&STANDARD.encode(dir)));
            assert!(script.contains(&format!("$helper='{payload}'")));
            assert!(script.contains(HELPER) && script.contains(DLL));
            assert!(!script.contains("-Recurse") && !script.contains("DeleteDriver"));
            assert!(
                script.find("NewBundle $stage").unwrap() < script.find("StopHelper $svc;").unwrap()
            );
        }
        assert!(command(&"x".repeat(4000), "", "", "", "").is_err());
    }
}
