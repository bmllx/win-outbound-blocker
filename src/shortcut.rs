use std::path::Path;
use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::MAX_PATH;
use windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
use windows::Win32::System::Com::{
    CoCreateInstance, IPersistFile, CLSCTX_INPROC_SERVER, STGM_READ,
};
use windows::Win32::UI::Shell::{
    IShellLinkW, IsUserAnAdmin, ShellExecuteW, ShellLink, SLGP_RAWPATH,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::firewall::clean_win32_path;

/// 解析用户选择或拖入的文件路径：
/// - 若是 `.lnk` 快捷方式，自动通过 `IShellLinkW` 解析真实目标 `.exe` 路径
/// - 若本身是 `.exe`，清理并返回规范 Win32 路径
pub fn resolve_selected_target(raw_path: &str) -> Result<(String, bool), String> {
    let cleaned = clean_win32_path(raw_path);
    let p = Path::new(&cleaned);

    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if ext == "lnk" {
        let resolved = resolve_lnk_target(&cleaned)?;
        let resolved_ext = Path::new(&resolved)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if resolved_ext != "exe" {
            return Err(format!(
                "该快捷方式指向的目标不是可执行软件：\n{}",
                resolved
            ));
        }
        return Ok((resolved, true));
    }

    if ext != "exe" {
        return Err(format!(
            "请选择电脑软件 (.exe) 或桌面快捷方式 (.lnk)。\n当前文件：{}",
            cleaned
        ));
    }

    if !p.is_file() {
        return Err(format!("找不到指定的程序文件：\n{}", cleaned));
    }

    Ok((cleaned, false))
}

fn resolve_lnk_target(lnk_path: &str) -> Result<String, String> {
    unsafe {
        let shell_link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("初始化快捷方式解析组件失败: {}", e))?;

        let persist_file: IPersistFile = shell_link
            .cast()
            .map_err(|e| format!("获取 IPersistFile 接口失败: {}", e))?;

        let wide_lnk: Vec<u16> = lnk_path.encode_utf16().chain(std::iter::once(0)).collect();
        persist_file
            .Load(PCWSTR(wide_lnk.as_ptr()), STGM_READ)
            .map_err(|e| format!("读取快捷方式文件失败: {}", e))?;

        let mut buf = [0u16; MAX_PATH as usize * 4];
        let mut find_data = WIN32_FIND_DATAW::default();
        shell_link
            .GetPath(&mut buf, &mut find_data, SLGP_RAWPATH.0 as u32)
            .map_err(|e| format!("解析快捷方式目标路径失败: {}", e))?;

        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let raw_target = String::from_utf16_lossy(&buf[..len]);
        let expanded = expand_if_needed(&raw_target);
        if expanded.trim().is_empty() {
            return Err("该快捷方式不包含有效的本地软件路径。".to_string());
        }
        Ok(clean_win32_path(&expanded))
    }
}

fn expand_if_needed(path: &str) -> String {
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;

    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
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
    path.to_string()
}

/// 使用标准 Shell 接口 `IsUserAnAdmin` 检测管理员权限（无需调用敏感 Token API）
pub fn is_process_elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

/// 以管理员权限重新启动自身
pub fn relaunch_self_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {}", e))?;
    let exe_str = clean_win32_path(&exe.to_string_lossy());
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let res = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if (res.0 as isize) <= 32 {
            return Err("用户取消了管理员权限授权，或提权启动失败。".to_string());
        }
    }
    Ok(())
}
