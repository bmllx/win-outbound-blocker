use std::collections::HashSet;
use std::path::{Path, PathBuf};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

use crate::firewall::{clean_win32_path, normalize_path_for_compare};
use crate::shortcut::resolve_selected_target;

#[derive(Clone, Debug)]
pub struct InstalledApp {
    pub display_name: String,
    pub exe_path: String,
}

/// 扫描当前 Windows 系统中已安装的常见桌面程序：
/// 1. 系统与当前用户的「开始菜单 -> 程序」快捷方式 (.lnk) 及桌面快捷方式
/// 2. 注册表 `Uninstall`（DisplayIcon / InstallLocation）与 `App Paths`
pub fn scan_installed_apps() -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut seen_paths = HashSet::<String>::new();

    // 1. 扫描开始菜单与桌面快捷方式（名称最准确，且直接指向主程序 exe）
    for root in collect_shortcut_roots() {
        scan_lnk_dir_recursive(&root, 0, 4, &mut apps, &mut seen_paths);
    }

    // 2. 扫描注册表 Uninstall 列表
    let uninstall_subkeys = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];
    for (hive, subkey) in uninstall_subkeys {
        scan_registry_uninstall(hive, subkey, &mut apps, &mut seen_paths);
    }

    // 3. 扫描注册表 App Paths
    let app_paths_subkeys = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ),
    ];
    for (hive, subkey) in app_paths_subkeys {
        scan_registry_app_paths(hive, subkey, &mut apps, &mut seen_paths);
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
    });
    apps
}

fn collect_shortcut_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(pd) = std::env::var("ProgramData") {
        roots.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        roots.push(PathBuf::from(profile).join("Desktop"));
    }
    if let Ok(public_dir) = std::env::var("PUBLIC") {
        roots.push(PathBuf::from(public_dir).join("Desktop"));
    }
    roots
}

fn is_ignored_shortcut_name(name_lower: &str) -> bool {
    const NOISE_KEYWORDS: &[&str] = &[
        "uninstall",
        "卸载",
        "remove",
        "readme",
        "help",
        "帮助",
        "manual",
        "website",
        "官网",
        "说明文档",
        "release notes",
    ];
    NOISE_KEYWORDS.iter().any(|kw| name_lower.contains(kw))
}

fn is_ignored_exe_filename(exe_path: &str) -> bool {
    let file_lower = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    if file_lower.is_empty() || !file_lower.ends_with(".exe") {
        return true;
    }

    const IGNORED_EXES: &[&str] = &[
        "msiexec.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "explorer.exe",
        "control.exe",
        "hh.exe",
    ];
    if IGNORED_EXES.contains(&file_lower.as_str()) {
        return true;
    }

    const IGNORED_PREFIXES: &[&str] = &[
        "unins",
        "uninstall",
        "setup",
        "crashreport",
        "crashhandler",
        " crashpad",
    ];
    IGNORED_PREFIXES.iter().any(|p| file_lower.starts_with(p))
}

fn try_register_app(
    display_name: &str,
    raw_exe_path: &str,
    apps: &mut Vec<InstalledApp>,
    seen_paths: &mut HashSet<String>,
) {
    let name = display_name.trim();
    if name.is_empty() || is_ignored_shortcut_name(&name.to_lowercase()) {
        return;
    }

    let clean_exe = clean_win32_path(raw_exe_path);
    if is_ignored_exe_filename(&clean_exe) {
        return;
    }

    if !Path::new(&clean_exe).is_file() {
        return;
    }

    // 排除本工具自身
    if let Ok(self_exe) = std::env::current_exe() {
        if normalize_path_for_compare(&self_exe.to_string_lossy())
            == normalize_path_for_compare(&clean_exe)
        {
            return;
        }
    }

    let norm = normalize_path_for_compare(&clean_exe);
    if seen_paths.insert(norm) {
        apps.push(InstalledApp {
            display_name: name.to_string(),
            exe_path: clean_exe,
        });
    }
}

fn scan_lnk_dir_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    apps: &mut Vec<InstalledApp>,
    seen_paths: &mut HashSet<String>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_lnk_dir_recursive(&path, depth + 1, max_depth, apps, seen_paths);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false)
        {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .trim();
            if stem.is_empty() || is_ignored_shortcut_name(&stem.to_lowercase()) {
                continue;
            }
            if let Ok((resolved_exe, _)) = resolve_selected_target(&path.to_string_lossy()) {
                try_register_app(stem, &resolved_exe, apps, seen_paths);
            }
        }
    }
}

fn scan_registry_uninstall(
    hive: HKEY,
    subkey_path: &str,
    apps: &mut Vec<InstalledApp>,
    seen_paths: &mut HashSet<String>,
) {
    unsafe {
        let wide_sub: Vec<u16> = subkey_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(hive, PCWSTR(wide_sub.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let status = RegEnumKeyExW(
                hkey,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if status != ERROR_SUCCESS {
                break;
            }
            index += 1;

            let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let child_wide: Vec<u16> = child_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut hitem = HKEY::default();
            if RegOpenKeyExW(hkey, PCWSTR(child_wide.as_ptr()), 0, KEY_READ, &mut hitem)
                == ERROR_SUCCESS
            {
                if let Some(display_name) = query_reg_string(hitem, "DisplayName") {
                    // 优先从 DisplayIcon 提取主程序 exe（例如 `"C:\...\app.exe",0`）
                    let mut found_exe = None;
                    if let Some(icon_raw) = query_reg_string(hitem, "DisplayIcon") {
                        if let Some(exe) = parse_exe_from_icon_string(&icon_raw) {
                            found_exe = Some(exe);
                        }
                    }

                    // 其次从 InstallLocation 目录寻找主 exe
                    if found_exe.is_none() {
                        if let Some(install_loc) = query_reg_string(hitem, "InstallLocation") {
                            found_exe = pick_main_exe_in_dir(&install_loc, &display_name);
                        }
                    }

                    if let Some(exe) = found_exe {
                        try_register_app(&display_name, &exe, apps, seen_paths);
                    }
                }
                let _ = RegCloseKey(hitem);
            }
        }

        let _ = RegCloseKey(hkey);
    }
}

fn scan_registry_app_paths(
    hive: HKEY,
    subkey_path: &str,
    apps: &mut Vec<InstalledApp>,
    seen_paths: &mut HashSet<String>,
) {
    unsafe {
        let wide_sub: Vec<u16> = subkey_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(hive, PCWSTR(wide_sub.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let status = RegEnumKeyExW(
                hkey,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if status != ERROR_SUCCESS {
                break;
            }
            index += 1;

            let exe_key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let child_wide: Vec<u16> = exe_key_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut hitem = HKEY::default();
            if RegOpenKeyExW(hkey, PCWSTR(child_wide.as_ptr()), 0, KEY_READ, &mut hitem)
                == ERROR_SUCCESS
            {
                if let Some(default_val) = query_reg_string(hitem, "") {
                    let clean = clean_win32_path(&expand_env(&default_val));
                    let stem = Path::new(&exe_key_name)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&exe_key_name);
                    try_register_app(stem, &clean, apps, seen_paths);
                }
                let _ = RegCloseKey(hitem);
            }
        }

        let _ = RegCloseKey(hkey);
    }
}

unsafe fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let name_ptr = if value_name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(wide_name.as_ptr())
    };

    let mut reg_type = Default::default();
    let mut byte_len = 0u32;
    if RegQueryValueExW(hkey, name_ptr, None, Some(&mut reg_type), None, Some(&mut byte_len))
        != ERROR_SUCCESS
        || byte_len == 0
        || byte_len > 65536
    {
        return None;
    }

    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }

    let u16_len = (byte_len as usize + 1) / 2;
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (u16_len * 2) as u32;
    if RegQueryValueExW(
        hkey,
        name_ptr,
        None,
        Some(&mut reg_type),
        Some(buf.as_mut_ptr() as *mut u8),
        Some(&mut actual_bytes),
    ) != ERROR_SUCCESS
    {
        return None;
    }

    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..len]).trim().to_string();
    if raw.is_empty() {
        None
    } else if reg_type == REG_EXPAND_SZ {
        Some(expand_env(&raw))
    } else {
        Some(raw)
    }
}

fn expand_env(input: &str) -> String {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    let wide: Vec<u16> = input.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let needed = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), None);
        if needed > 0 {
            let mut out = vec![0u16; needed as usize];
            let written = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut out));
            if written > 0 {
                let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
                return String::from_utf16_lossy(&out[..len]);
            }
        }
    }
    input.to_string()
}

fn parse_exe_from_icon_string(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    if let Some((left, right)) = s.rsplit_once(',') {
        if right.trim().parse::<i32>().is_ok() {
            s = left.trim().to_string();
        }
    }
    let cleaned = clean_win32_path(&expand_env(&s));
    if cleaned.to_lowercase().ends_with(".exe") && !is_ignored_exe_filename(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn pick_main_exe_in_dir(raw_dir: &str, display_name: &str) -> Option<String> {
    let clean_dir = clean_win32_path(&expand_env(raw_dir));
    let dir_path = Path::new(&clean_dir);
    if !dir_path.is_dir() {
        return None;
    }

    let entries = std::fs::read_dir(dir_path).ok()?;
    let mut candidates = Vec::<PathBuf>::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let s = p.to_string_lossy();
            if !is_ignored_exe_filename(&s) {
                candidates.push(p);
            }
        }
    }

    if candidates.len() == 1 {
        return Some(candidates[0].to_string_lossy().to_string());
    }

    let norm_disp: String = display_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_lowercase();

    if !norm_disp.is_empty() {
        for c in &candidates {
            let stem_norm: String = c
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .chars()
                .filter(|ch| ch.is_alphanumeric())
                .collect::<String>()
                .to_lowercase();
            if !stem_norm.is_empty()
                && (norm_disp.contains(&stem_norm) || stem_norm.contains(&norm_disp))
            {
                return Some(c.to_string_lossy().to_string());
            }
        }
    }

    None
}
