#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "windows")]
mod domain_resolver;
#[cfg(target_os = "windows")]
mod firewall;
#[cfg(target_os = "windows")]
mod gui;
#[cfg(target_os = "windows")]
mod installed_apps;
#[cfg(target_os = "windows")]
mod process_mgr;
#[cfg(target_os = "windows")]
mod shortcut;

#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_os = "windows")]
pub static LAST_STAGE: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "windows")]
pub fn set_stage(stage: u32) {
    LAST_STAGE.store(stage, Ordering::Relaxed);
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn unhandled_seh_filter(
    info: *const windows::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS,
) -> i32 {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Diagnostics::Debug::EXCEPTION_EXECUTE_HANDLER;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let code = if !info.is_null() && !(*info).ExceptionRecord.is_null() {
        (*(*info).ExceptionRecord).ExceptionCode.0 as u32
    } else {
        0
    };
    let stage = LAST_STAGE.load(Ordering::Relaxed);
    let msg = format!(
        "断网小精灵遇到底层系统异常，未能正常启动。\n\n异常代码: 0x{:08X}\n执行阶段: {}\n\n请把这两行信息发给我，我可以立刻精准修复。",
        code, stage
    );
    let wide: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let _ = MessageBoxW(
        None,
        PCWSTR(wide.as_ptr()),
        w!("断网小精灵异常诊断"),
        MB_OK | MB_ICONERROR,
    );
    EXCEPTION_EXECUTE_HANDLER
}

#[cfg(target_os = "windows")]
fn main() {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONQUESTION, MB_OK, MB_YESNO,
    };

    unsafe {
        SetUnhandledExceptionFilter(Some(unhandled_seh_filter));
    }

    set_stage(1);

    std::panic::set_hook(Box::new(|info| {
        let stage = LAST_STAGE.load(Ordering::Relaxed);
        let msg = format!("程序内部异常（阶段 {}）：\n{}", stage, info);
        let wide: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR(wide.as_ptr()),
                w!("断网小精灵错误提示"),
                MB_OK | MB_ICONERROR,
            );
        }
    }));

    unsafe {
        set_stage(2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

        set_stage(3);
        if !shortcut::is_process_elevated() {
            let ans = MessageBoxW(
                None,
                w!("「断网小精灵」需要系统授权才能帮你限制软件联网。\n\n是否现在点击「是」开启权限启动？"),
                w!("断网小精灵"),
                MB_YESNO | MB_ICONQUESTION,
            );
            if ans.0 == 6 {
                if shortcut::relaunch_self_as_admin().is_ok() {
                    CoUninitialize();
                    return;
                }
            }
        }

        set_stage(4);
        if let Err(err) = gui::run_app() {
            let wide: Vec<u16> = err.encode_utf16().chain(std::iter::once(0)).collect();
            let _ = MessageBoxW(
                None,
                PCWSTR(wide.as_ptr()),
                w!("断网小精灵启动提示"),
                MB_OK | MB_ICONERROR,
            );
        }

        CoUninitialize();
    }
}

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("本软件专为 Windows 平台设计，请使用 `cargo build --release --target x86_64-pc-windows-gnu` 编译生成 .exe。");
}
