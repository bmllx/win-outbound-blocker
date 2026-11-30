use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM, WAIT_OBJECT_0, WPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SW_SHOWNORMAL, WM_CLOSE,
};

use crate::firewall::{clean_win32_path, normalize_path_for_compare};

#[derive(Clone, Debug)]
pub struct RestartSummary {
    pub closed_instances: usize,
}

/// 若目标程序正在运行则先结束所有实例并重新启动；若未运行则直接启动它。
pub fn restart_or_start_program(raw_exe_path: &str) -> Result<RestartSummary, String> {
    let clean_exe = clean_win32_path(raw_exe_path);
    let exe_path = Path::new(&clean_exe);
    if !exe_path.is_file() {
        return Err(format!("无法启动程序，文件不存在：\n{}", clean_exe));
    }

    let target_norm = normalize_path_for_compare(&clean_exe);
    let running_pids = find_matching_pids(&target_norm);
    let closed_instances = running_pids.len();

    if !running_pids.is_empty() {
        close_and_terminate_pids(&running_pids);
        std::thread::sleep(Duration::from_millis(180));
    }

    launch_target_exe(&clean_exe)?;

    Ok(RestartSummary { closed_instances })
}

fn find_matching_pids(target_norm_path: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let self_pid = unsafe { GetCurrentProcessId() };

    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return pids;
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != self_pid {
                    if let Some(full_path) = query_process_image_path(pid) {
                        if normalize_path_for_compare(&full_path) == target_norm_path {
                            pids.push(pid);
                        }
                    }
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
    }

    pids
}

unsafe fn query_process_image_path(pid: u32) -> Option<String> {
    let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
    let mut buf = [0u16; 2048];
    let mut size = buf.len() as u32;
    let ok = QueryFullProcessImageNameW(
        hproc,
        PROCESS_NAME_WIN32,
        PWSTR(buf.as_mut_ptr()),
        &mut size,
    )
    .is_ok();
    let _ = CloseHandle(hproc);

    if ok && size > 0 {
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    } else {
        None
    }
}

struct CloseWindowsCtx {
    pids: HashSet<u32>,
}

unsafe extern "system" fn enum_windows_close_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &*(lparam.0 as *const CloseWindowsCtx);
    let mut win_pid = 0u32;
    GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
    if ctx.pids.contains(&win_pid) && IsWindowVisible(hwnd).as_bool() {
        let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
    }
    BOOL(1)
}

fn close_and_terminate_pids(pids: &[u32]) {
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    let ctx = CloseWindowsCtx { pids: pid_set };

    unsafe {
        let _ = EnumWindows(
            Some(enum_windows_close_cb),
            LPARAM(&ctx as *const CloseWindowsCtx as isize),
        );

        let deadline = Instant::now() + Duration::from_millis(700);
        while Instant::now() < deadline {
            let any_alive = pids.iter().any(|&pid| is_pid_still_running(pid));
            if !any_alive {
                return;
            }
            std::thread::sleep(Duration::from_millis(80));
        }

        for &pid in pids {
            if let Ok(hproc) = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid) {
                let _ = TerminateProcess(hproc, 0);
                let _ = WaitForSingleObject(hproc, 2500);
                let _ = CloseHandle(hproc);
            }
        }
    }
}

unsafe fn is_pid_still_running(pid: u32) -> bool {
    let Ok(hproc) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
        return false;
    };
    let wait_res = WaitForSingleObject(hproc, 0);
    let _ = CloseHandle(hproc);
    wait_res != WAIT_OBJECT_0
}

/// 使用标准 `ShellExecuteW` 启动目标程序（不使用敏感的跨进程令牌复制 API，避免触发杀毒软件误报）
fn launch_target_exe(exe_path: &str) -> Result<(), String> {
    let work_dir = Path::new(exe_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    unsafe {
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let file: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let dir: Vec<u16> = work_dir.encode_utf16().chain(std::iter::once(0)).collect();

        let res = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            if work_dir.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(dir.as_ptr())
            },
            SW_SHOWNORMAL,
        );

        if (res.0 as isize) <= 32 {
            return Err(format!(
                "重新启动程序失败（错误码: {}）：\n{}",
                res.0 as isize, exe_path
            ));
        }
    }

    Ok(())
}
