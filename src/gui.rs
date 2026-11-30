use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateCompatibleDC, CreateFontW, CreatePen, CreateSolidBrush, DeleteDC,
    DeleteObject, DrawTextW, EndPaint, FillRect, GetObjectW, InvalidateRect, RoundRect,
    SelectObject, SetBkColor, SetBkMode, SetStretchBltMode, SetTextColor, StretchBlt, UpdateWindow,
    BITMAP, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DEFAULT_QUALITY, DT_CENTER,
    DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HALFTONE, HBITMAP,
    HBRUSH, HDC, HFONT, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, BST_CHECKED, BST_UNCHECKED, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES,
    INITCOMMONCONTROLSEX, LIST_VIEW_ITEM_STATE_FLAGS, LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT,
    LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS,
    LVM_ENSUREVISIBLE, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETCOLUMNWIDTH,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVS_EX_DOUBLEBUFFER,
    LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
    LVNI_SELECTED, WC_BUTTONW, WC_COMBOBOXW, WC_EDITW, WC_LISTVIEWW, WC_STATICW,
};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    DragAcceptFiles, DragFinish, DragQueryFileW, FileOpenDialog, IFileOpenDialog,
    FOS_FILEMUSTEXIST, FOS_NODEREFERENCELINKS, FOS_PATHMUSTEXIST, HDROP, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyWindow,
    DispatchMessageW, DrawIconEx, GetClientRect, GetMessageW, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsWindow, LoadCursorW, LoadImageW, MoveWindow, PostMessageW, PostQuitMessage,
    RegisterClassW, SendMessageW, SetForegroundWindow, SetWindowTextW, ShowWindow,
    TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON,
    BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CBN_SELCHANGE, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL,
    CB_RESETCONTENT, CB_SETCURSEL, CB_SETDROPPEDWIDTH, CB_SHOWDROPDOWN, CW_USEDEFAULT, DI_NORMAL,
    ES_AUTOHSCROLL, HICON, HMENU, ICON_BIG, ICON_SMALL, IDC_ARROW, IMAGE_BITMAP, IMAGE_ICON,
    LR_DEFAULTCOLOR, LR_DEFAULTSIZE, LR_SHARED, MINMAXINFO, MSG, MSGFLT_ALLOW, SW_HIDE, SW_SHOW,
    WM_APP, WM_CLOSE, WM_COMMAND, WM_COPYDATA, WM_CREATE, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_DPICHANGED, WM_DROPFILES, WM_GETMINMAXINFO, WM_KEYDOWN, WM_PAINT, WM_SETFONT, WM_SETICON,
    WM_SIZE, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_GROUP, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_OVERLAPPEDWINDOW, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::firewall::{
    block_app_all_network, block_app_specific_domains, delete_managed_rule,
    friendly_name_from_path, list_managed_rules, normalize_path_for_compare,
    set_managed_rule_enabled, ManagedRule, UpsertOutcome,
};
use crate::installed_apps::{scan_installed_apps, InstalledApp};
use crate::process_mgr::restart_or_start_program;
use crate::shortcut::{is_process_elevated, resolve_selected_target};

const WM_COPYGLOBALDATA_MSG: u32 = 0x0049;
const EM_SETCUEBANNER_MSG: u32 = 0x1501;
const WM_APP_LOAD_DATA: u32 = WM_APP + 20;

const ID_LBL_HDR_TITLE: usize = 2001;
const ID_LBL_HDR_SUB: usize = 2002;
const ID_RADIO_MODE_ALL: usize = 2003;
const ID_RADIO_MODE_DOMAIN: usize = 2004;
const ID_LBL_APP: usize = 2005;
const ID_COMBO_APP: usize = 2006;
const ID_BTN_BROWSE: usize = 2007;
const ID_LBL_DOMAIN: usize = 2008;
const ID_EDIT_DOMAIN: usize = 2009;
const ID_CHK_RESTART: usize = 2010;
const ID_BTN_APPLY: usize = 2011;
const ID_LBL_LIST_HDR: usize = 2012;
const ID_LIST_RULES: usize = 2013;
const ID_BTN_TOGGLE: usize = 2014;
const ID_BTN_REMOVE: usize = 2015;
const ID_BTN_REFRESH: usize = 2016;
const ID_LBL_STATUS: usize = 2017;
const ID_BTN_DONATE: usize = 2018;

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

const COL_WIN_BG: COLORREF = rgb(244, 247, 252);
const COL_BANNER_BG: COLORREF = rgb(232, 243, 255);
const COL_BANNER_BORDER: COLORREF = rgb(196, 222, 252);
const COL_CARD_BG: COLORREF = rgb(255, 255, 255);
const COL_CARD_BORDER: COLORREF = rgb(219, 228, 240);

const COL_TEXT_PRIMARY: COLORREF = rgb(20, 32, 50);
const COL_TEXT_MUTED: COLORREF = rgb(92, 108, 130);
const COL_TEXT_SUCCESS: COLORREF = rgb(16, 124, 65);
const COL_TEXT_WARN: COLORREF = rgb(176, 96, 0);
const COL_TEXT_ERR: COLORREF = rgb(196, 43, 28);

#[derive(Clone, Copy, PartialEq, Eq)]
enum UiMode {
    BlockAllNetwork,
    BlockSpecificDomain,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusTone {
    Normal,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Copy, Default)]
struct CardLayoutRects {
    banner: RECT,
    icon_pos: POINT,
    icon_size: i32,
    card_top: RECT,
    card_bottom: RECT,
}

/// 所有窗口句柄与绘图状态均为 `Copy`，存放在 `Cell` 中，彻底杜绝 Win32 消息同步重入时的借用冲突！
#[derive(Clone, Copy)]
struct UiHandles {
    ready: bool,
    font_title: HFONT,
    font_regular: HFONT,
    font_bold: HFONT,

    brush_win_bg: HBRUSH,
    brush_banner_bg: HBRUSH,
    brush_card_bg: HBRUSH,
    header_icon: HICON,

    lbl_hdr_title: HWND,
    lbl_hdr_sub: HWND,
    btn_donate: HWND,

    radio_mode_all: HWND,
    radio_mode_domain: HWND,
    current_mode: UiMode,

    lbl_app: HWND,
    combo_app: HWND,
    btn_browse: HWND,

    lbl_domain: HWND,
    edit_domain: HWND,

    chk_restart: HWND,
    btn_apply: HWND,

    lbl_list_hdr: HWND,
    list_rules: HWND,
    btn_toggle: HWND,
    btn_remove: HWND,
    btn_refresh: HWND,

    lbl_status: HWND,
    status_tone: StatusTone,

    rects: CardLayoutRects,
}

impl Default for UiHandles {
    fn default() -> Self {
        Self {
            ready: false,
            font_title: HFONT::default(),
            font_regular: HFONT::default(),
            font_bold: HFONT::default(),
            brush_win_bg: HBRUSH::default(),
            brush_banner_bg: HBRUSH::default(),
            brush_card_bg: HBRUSH::default(),
            header_icon: HICON::default(),
            lbl_hdr_title: HWND::default(),
            lbl_hdr_sub: HWND::default(),
            btn_donate: HWND::default(),
            radio_mode_all: HWND::default(),
            radio_mode_domain: HWND::default(),
            current_mode: UiMode::BlockAllNetwork,
            lbl_app: HWND::default(),
            combo_app: HWND::default(),
            btn_browse: HWND::default(),
            lbl_domain: HWND::default(),
            edit_domain: HWND::default(),
            chk_restart: HWND::default(),
            btn_apply: HWND::default(),
            lbl_list_hdr: HWND::default(),
            list_rules: HWND::default(),
            btn_toggle: HWND::default(),
            btn_remove: HWND::default(),
            btn_refresh: HWND::default(),
            lbl_status: HWND::default(),
            status_tone: StatusTone::Normal,
            rects: CardLayoutRects::default(),
        }
    }
}

thread_local! {
    static UI_STATE: Cell<UiHandles> = Cell::new(UiHandles::default());
    static DONATE_WND: Cell<HWND> = Cell::new(HWND::default());
    static DONATE_BMP: Cell<HBITMAP> = Cell::new(HBITMAP::default());
    static DONATE_CLASS_REG: Cell<bool> = const { Cell::new(false) };
    static INSTALLED_APPS: RefCell<Vec<InstalledApp>> = const { RefCell::new(Vec::new()) };
    static CACHED_RULES: RefCell<Vec<ManagedRule>> = const { RefCell::new(Vec::new()) };
}

// 下面 4 个纯数据读写辅助函数内部绝不调用任何 Win32 API，从根源避免跨消息重入借用
fn get_installed_apps() -> Vec<InstalledApp> {
    INSTALLED_APPS.with(|v| v.borrow().clone())
}

fn set_installed_apps(apps: Vec<InstalledApp>) {
    INSTALLED_APPS.with(|v| *v.borrow_mut() = apps);
}

fn get_cached_rules() -> Vec<ManagedRule> {
    CACHED_RULES.with(|v| v.borrow().clone())
}

fn set_cached_rules(rules: Vec<ManagedRule>) {
    CACHED_RULES.with(|v| *v.borrow_mut() = rules);
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn get_window_dpi(hwnd: HWND) -> i32 {
    let dpi = GetDpiForWindow(hwnd) as i32;
    if dpi > 0 {
        dpi
    } else {
        96
    }
}

fn scale_px(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

unsafe fn create_ui_fonts(dpi: i32) -> (HFONT, HFONT, HFONT) {
    let face = to_wide("Microsoft YaHei UI");
    let mut lf_face = [0u16; 32];
    for (i, &ch) in face.iter().take(31).enumerate() {
        lf_face[i] = ch;
    }

    let mk_font = |pt_px: i32, weight: i32| -> HFONT {
        CreateFontW(
            -scale_px(pt_px, dpi),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            OUT_DEFAULT_PRECIS.0 as u32,
            CLIP_DEFAULT_PRECIS.0 as u32,
            DEFAULT_QUALITY.0 as u32,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            PCWSTR(lf_face.as_ptr()),
        )
    };

    (
        mk_font(18, FW_BOLD.0 as i32),
        mk_font(14, FW_NORMAL.0 as i32),
        mk_font(14, FW_SEMIBOLD.0 as i32),
    )
}

unsafe fn load_sprite_icon_sized(size: i32) -> HICON {
    let Ok(hinst) = GetModuleHandleW(None) else {
        return HICON::default();
    };
    if let Ok(handle) = LoadImageW(
        hinst,
        PCWSTR(1usize as *const u16),
        IMAGE_ICON,
        size,
        size,
        Default::default(),
    ) {
        HICON(handle.0)
    } else {
        HICON::default()
    }
}

unsafe fn read_control_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let copied = GetWindowTextW(hwnd, &mut buf);
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..copied as usize])
}

unsafe fn set_control_text(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    let _ = SetWindowTextW(hwnd, PCWSTR(wide.as_ptr()));
}

pub fn run_app() -> Result<(), String> {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hinstance = GetModuleHandleW(None).map_err(|e| format!("初始化失败: {}", e))?;
        let class_name = w!("NetSpriteSimpleWnd");

        crate::set_stage(10);
        let app_icon_big = LoadImageW(
            hinstance,
            PCWSTR(1usize as *const u16),
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        )
        .map(|h| HICON(h.0))
        .unwrap_or_default();

        let bg_brush = CreateSolidBrush(COL_WIN_BG);

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            hIcon: app_icon_big,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: bg_brush,
            lpszClassName: class_name,
            ..Default::default()
        };

        crate::set_stage(11);
        if RegisterClassW(&wc) == 0 {
            return Err("创建界面窗口失败".to_string());
        }

        crate::set_stage(12);
        let title = to_wide("断网小精灵 — 软件联网与网站屏蔽助手");
        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW
                | WS_CLIPCHILDREN
                | WS_CAPTION
                | WS_SYSMENU
                | WS_MINIMIZEBOX
                | WS_MAXIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            780,
            600,
            None,
            None,
            hinstance,
            None,
        )
        .map_err(|e| format!("打开窗口失败: {}", e))?;

        if !app_icon_big.0.is_null() {
            SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(ICON_BIG as usize),
                LPARAM(app_icon_big.0 as isize),
            );
            SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(ICON_SMALL as usize),
                LPARAM(app_icon_big.0 as isize),
            );
        }

        crate::set_stage(13);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        let _ = PostMessageW(hwnd, WM_APP_LOAD_DATA, WPARAM(0), LPARAM(0));

        crate::set_stage(18);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            on_create(hwnd);
            LRESULT(0)
        }
        WM_SIZE => {
            if UI_STATE.with(|c| c.get()).ready {
                layout_controls(hwnd);
                let _ = InvalidateRect(hwnd, None, true);
            }
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let dpi = get_window_dpi(hwnd);
            let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
            mmi.ptMinTrackSize = POINT {
                x: scale_px(680, dpi),
                y: scale_px(530, dpi),
            };
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let suggested = &*(lparam.0 as *const RECT);
            let _ = MoveWindow(
                hwnd,
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                true,
            );
            if UI_STATE.with(|c| c.get()).ready {
                refresh_dpi_resources(hwnd);
                layout_controls(hwnd);
                let _ = InvalidateRect(hwnd, None, true);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            on_paint(hwnd);
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            let ui = UI_STATE.with(|c| c.get());
            if !ui.ready {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let hdc = HDC(wparam.0 as *mut _);
            let ctrl = HWND(lparam.0 as *mut _);
            if ctrl == ui.lbl_hdr_title {
                SetBkColor(hdc, COL_BANNER_BG);
                SetTextColor(hdc, COL_TEXT_PRIMARY);
                LRESULT(ui.brush_banner_bg.0 as isize)
            } else if ctrl == ui.lbl_hdr_sub {
                SetBkColor(hdc, COL_BANNER_BG);
                SetTextColor(hdc, COL_TEXT_MUTED);
                LRESULT(ui.brush_banner_bg.0 as isize)
            } else if ctrl == ui.lbl_status {
                SetBkColor(hdc, COL_WIN_BG);
                let color = match ui.status_tone {
                    StatusTone::Normal => COL_TEXT_MUTED,
                    StatusTone::Success => COL_TEXT_SUCCESS,
                    StatusTone::Warning => COL_TEXT_WARN,
                    StatusTone::Error => COL_TEXT_ERR,
                };
                SetTextColor(hdc, color);
                LRESULT(ui.brush_win_bg.0 as isize)
            } else if ctrl == ui.lbl_list_hdr {
                SetBkColor(hdc, COL_CARD_BG);
                SetTextColor(hdc, COL_TEXT_MUTED);
                LRESULT(ui.brush_card_bg.0 as isize)
            } else {
                SetBkColor(hdc, COL_CARD_BG);
                SetTextColor(hdc, COL_TEXT_PRIMARY);
                LRESULT(ui.brush_card_bg.0 as isize)
            }
        }
        WM_DROPFILES => {
            let hdrop = HDROP(wparam.0 as *mut _);
            on_drop_files(hdrop);
            LRESULT(0)
        }
        WM_APP_LOAD_DATA => {
            on_initial_data_load();
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            let notif = ((wparam.0 >> 16) & 0xFFFF) as u32;
            on_command(hwnd, id, notif);
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            let ui = UI_STATE.with(|c| {
                let old = c.get();
                let mut cleared = old;
                cleared.ready = false;
                c.set(cleared);
                old
            });
            for f in [ui.font_title, ui.font_regular, ui.font_bold] {
                if !f.0.is_null() {
                    let _ = DeleteObject(f);
                }
            }
            for b in [ui.brush_win_bg, ui.brush_banner_bg, ui.brush_card_bg] {
                if !b.0.is_null() {
                    let _ = DeleteObject(b);
                }
            }
            if !ui.header_icon.0.is_null() {
                let _ = DestroyIcon(ui.header_icon);
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn on_paint(hwnd: HWND) {
    let mut ps = PAINTSTRUCT::default();
    let hdc = BeginPaint(hwnd, &mut ps);
    let ui = UI_STATE.with(|c| c.get());

    if ui.ready {
        let dpi = get_window_dpi(hwnd);
        let radius = scale_px(12, dpi);

        let mut client_rc = RECT::default();
        if GetClientRect(hwnd, &mut client_rc).is_ok() {
            FillRect(hdc, &client_rc, ui.brush_win_bg);
        }

        // 1. 顶部小精灵欢迎横幅圆角卡片
        let pen_banner = CreatePen(PS_SOLID, 1, COL_BANNER_BORDER);
        let old_pen = SelectObject(hdc, pen_banner);
        let old_brush = SelectObject(hdc, ui.brush_banner_bg);
        let b = &ui.rects.banner;
        let _ = RoundRect(hdc, b.left, b.top, b.right, b.bottom, radius, radius);

        if !ui.header_icon.0.is_null() {
            let _ = DrawIconEx(
                hdc,
                ui.rects.icon_pos.x,
                ui.rects.icon_pos.y,
                ui.header_icon,
                ui.rects.icon_size,
                ui.rects.icon_size,
                0,
                None,
                DI_NORMAL,
            );
        }

        // 2. 上下两张纯白圆角卡片
        let pen_card = CreatePen(PS_SOLID, 1, COL_CARD_BORDER);
        SelectObject(hdc, pen_card);
        SelectObject(hdc, ui.brush_card_bg);

        let c1 = &ui.rects.card_top;
        let _ = RoundRect(hdc, c1.left, c1.top, c1.right, c1.bottom, radius, radius);

        let c2 = &ui.rects.card_bottom;
        let _ = RoundRect(hdc, c2.left, c2.top, c2.right, c2.bottom, radius, radius);

        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        let _ = DeleteObject(pen_banner);
        let _ = DeleteObject(pen_card);
    }

    let _ = EndPaint(hwnd, &ps);
}

unsafe fn on_create(hwnd: HWND) {
    let hinst = GetModuleHandleW(None).unwrap_or_default();
    let dpi = get_window_dpi(hwnd);
    let (font_title, font_regular, font_bold) = create_ui_fonts(dpi);

    let brush_win_bg = CreateSolidBrush(COL_WIN_BG);
    let brush_banner_bg = CreateSolidBrush(COL_BANNER_BG);
    let brush_card_bg = CreateSolidBrush(COL_CARD_BG);
    let header_icon = load_sprite_icon_sized(scale_px(46, dpi));

    let mut rc = RECT::default();
    let _ = GetWindowRect(hwnd, &mut rc);
    let _ = MoveWindow(
        hwnd,
        rc.left,
        rc.top,
        scale_px(780, dpi),
        scale_px(600, dpi),
        false,
    );

    DragAcceptFiles(hwnd, true);
    let _ = ChangeWindowMessageFilterEx(hwnd, WM_DROPFILES, MSGFLT_ALLOW, None);
    let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, None);
    let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYGLOBALDATA_MSG, MSGFLT_ALLOW, None);

    let mk_ctrl = |ex_style, class: PCWSTR, text: &str, style, id: usize| -> HWND {
        let wide = to_wide(text);
        CreateWindowExW(
            ex_style,
            class,
            PCWSTR(wide.as_ptr()),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            10,
            10,
            hwnd,
            HMENU(id as *mut _),
            hinst,
            None,
        )
        .unwrap_or_default()
    };

    let lbl_hdr_title = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "断网小精灵",
        Default::default(),
        ID_LBL_HDR_TITLE,
    );
    let lbl_hdr_sub = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "一键让软件彻底断网，或只屏蔽指定网站（支持直接拖入桌面图标）",
        Default::default(),
        ID_LBL_HDR_SUB,
    );

    let btn_donate = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "赞赏支持",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
        ID_BTN_DONATE,
    );

    let radio_mode_all = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "完全禁止软件联网（彻底断网）",
        WS_GROUP
            | WS_TABSTOP
            | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_AUTORADIOBUTTON as u32),
        ID_RADIO_MODE_ALL,
    );
    SendMessageW(
        radio_mode_all,
        BM_SETCHECK,
        WPARAM(BST_CHECKED.0 as usize),
        LPARAM(0),
    );

    let radio_mode_domain = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "只禁止该软件打开某个网站（不影响其他软件）",
        WS_TABSTOP
            | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_AUTORADIOBUTTON as u32),
        ID_RADIO_MODE_DOMAIN,
    );

    let lbl_app = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "选择软件：",
        Default::default(),
        ID_LBL_APP,
    );

    let combo_app = mk_ctrl(
        Default::default(),
        WC_COMBOBOXW,
        "",
        WS_TABSTOP
            | WS_VSCROLL
            | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
        ID_COMBO_APP,
    );

    let btn_browse = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "找不到？手动选软件",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
        ID_BTN_BROWSE,
    );

    let lbl_domain = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "屏蔽网站：",
        Default::default(),
        ID_LBL_DOMAIN,
    );
    let edit_domain = mk_ctrl(
        WS_EX_CLIENTEDGE,
        WC_EDITW,
        "",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(ES_AUTOHSCROLL as u32),
        ID_EDIT_DOMAIN,
    );
    let domain_cue = to_wide("输入网址即可，如 baidu.com（直接从浏览器复制粘贴网页链接也可以）");
    SendMessageW(
        edit_domain,
        EM_SETCUEBANNER_MSG,
        WPARAM(1),
        LPARAM(domain_cue.as_ptr() as isize),
    );
    let _ = ShowWindow(lbl_domain, SW_HIDE);
    let _ = ShowWindow(edit_domain, SW_HIDE);

    let chk_restart = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "设置后自动重启这个软件（推荐，让设置马上生效）",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
        ID_CHK_RESTART,
    );
    SendMessageW(
        chk_restart,
        BM_SETCHECK,
        WPARAM(BST_CHECKED.0 as usize),
        LPARAM(0),
    );

    let btn_apply = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "立即禁止联网",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_DEFPUSHBUTTON as u32),
        ID_BTN_APPLY,
    );

    let lbl_list_hdr = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "当前已限制的软件列表（不想拦了选中后点下方「恢复正常联网」即可）：",
        Default::default(),
        ID_LBL_LIST_HDR,
    );

    let list_rules = mk_ctrl(
        Default::default(),
        WC_LISTVIEWW,
        "",
        WS_BORDER
            | WS_TABSTOP
            | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
                LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            ),
        ID_LIST_RULES,
    );
    let ex_lv_style = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
    SendMessageW(
        list_rules,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        WPARAM(ex_lv_style as usize),
        LPARAM(ex_lv_style as isize),
    );
    init_listview_columns(list_rules, dpi);

    let btn_toggle = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "暂停 / 继续限制",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
        ID_BTN_TOGGLE,
    );

    let btn_remove = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "恢复正常联网（解除限制）",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
        ID_BTN_REMOVE,
    );

    let btn_refresh = mk_ctrl(
        Default::default(),
        WC_BUTTONW,
        "刷新",
        WS_TABSTOP | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
        ID_BTN_REFRESH,
    );

    let lbl_status = mk_ctrl(
        Default::default(),
        WC_STATICW,
        "正在读取电脑上已安装的软件...",
        Default::default(),
        ID_LBL_STATUS,
    );

    let handles = UiHandles {
        ready: true,
        font_title,
        font_regular,
        font_bold,
        brush_win_bg,
        brush_banner_bg,
        brush_card_bg,
        header_icon,
        lbl_hdr_title,
        lbl_hdr_sub,
        btn_donate,
        radio_mode_all,
        radio_mode_domain,
        current_mode: UiMode::BlockAllNetwork,
        lbl_app,
        combo_app,
        btn_browse,
        lbl_domain,
        edit_domain,
        chk_restart,
        btn_apply,
        lbl_list_hdr,
        list_rules,
        btn_toggle,
        btn_remove,
        btn_refresh,
        lbl_status,
        status_tone: StatusTone::Normal,
        rects: CardLayoutRects::default(),
    };
    UI_STATE.with(|c| c.set(handles));

    crate::set_stage(16);
    apply_fonts_to_all();
    layout_controls(hwnd);
}

unsafe fn on_initial_data_load() {
    crate::set_stage(20);
    populate_installed_apps_combo();

    crate::set_stage(21);
    reload_rules_into_listview(None);

    crate::set_stage(22);
    let app_cnt = get_installed_apps().len();
    if is_process_elevated() {
        set_status_message(
            StatusTone::Normal,
            &format!(
                "✨ 准备就绪：已找到电脑里的 {} 款软件，点击上方「选择软件」即可开始使用",
                app_cnt
            ),
        );
    } else {
        set_status_message(
            StatusTone::Warning,
            "⚠ 当前未开启管理员权限，请关闭后右键选择「以管理员身份运行」才能生效哦",
        );
    }
}

unsafe fn populate_installed_apps_combo() {
    let mut apps = scan_installed_apps();

    let mut name_counts = HashMap::<String, usize>::new();
    for a in &apps {
        *name_counts.entry(a.display_name.to_lowercase()).or_insert(0) += 1;
    }
    for a in &mut apps {
        if name_counts.get(&a.display_name.to_lowercase()).copied().unwrap_or(0) > 1 {
            if let Some(folder) = Path::new(&a.exe_path)
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
            {
                a.display_name = format!("{} ({})", a.display_name, folder);
            }
        }
    }

    let combo_hwnd = UI_STATE.with(|c| c.get()).combo_app;
    rebuild_combo_items(combo_hwnd, &apps, None);
    set_installed_apps(apps);
}

unsafe fn rebuild_combo_items(combo_hwnd: HWND, apps: &[InstalledApp], select_idx: Option<usize>) {
    SendMessageW(combo_hwnd, CB_RESETCONTENT, WPARAM(0), LPARAM(0));
    let placeholder = to_wide("👉 请点击这里，从电脑已安装的软件中选择...");
    SendMessageW(
        combo_hwnd,
        CB_ADDSTRING,
        WPARAM(0),
        LPARAM(placeholder.as_ptr() as isize),
    );

    for app in apps {
        let wide = to_wide(&app.display_name);
        SendMessageW(
            combo_hwnd,
            CB_ADDSTRING,
            WPARAM(0),
            LPARAM(wide.as_ptr() as isize),
        );
    }

    let combo_sel = match select_idx {
        Some(idx) => idx + 1,
        None => 0,
    };
    SendMessageW(combo_hwnd, CB_SETCURSEL, WPARAM(combo_sel), LPARAM(0));
}

unsafe fn init_listview_columns(lv: HWND, dpi: i32) {
    let cols = [
        ("当前状态", scale_px(115, dpi)),
        ("软件名称", scale_px(210, dpi)),
        ("限制效果", scale_px(360, dpi)),
    ];

    for (idx, (title, width)) in cols.iter().enumerate() {
        let mut wide = to_wide(title);
        let col = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
            fmt: LVCFMT_LEFT,
            cx: *width,
            pszText: PWSTR(wide.as_mut_ptr()),
            ..Default::default()
        };
        SendMessageW(
            lv,
            LVM_INSERTCOLUMNW,
            WPARAM(idx),
            LPARAM(&col as *const LVCOLUMNW as isize),
        );
    }
}

unsafe fn apply_fonts_to_all() {
    let ui = UI_STATE.with(|c| c.get());

    SendMessageW(
        ui.lbl_hdr_title,
        WM_SETFONT,
        WPARAM(ui.font_title.0 as usize),
        LPARAM(1),
    );

    let regular_ctrls = [
        ui.lbl_hdr_sub,
        ui.btn_donate,
        ui.lbl_app,
        ui.combo_app,
        ui.btn_browse,
        ui.lbl_domain,
        ui.edit_domain,
        ui.chk_restart,
        ui.lbl_list_hdr,
        ui.list_rules,
        ui.btn_toggle,
        ui.btn_remove,
        ui.btn_refresh,
    ];
    for c in regular_ctrls {
        SendMessageW(c, WM_SETFONT, WPARAM(ui.font_regular.0 as usize), LPARAM(1));
    }

    for bold_ctrl in [
        ui.radio_mode_all,
        ui.radio_mode_domain,
        ui.btn_apply,
        ui.lbl_status,
    ] {
        SendMessageW(
            bold_ctrl,
            WM_SETFONT,
            WPARAM(ui.font_bold.0 as usize),
            LPARAM(1),
        );
    }
}

unsafe fn refresh_dpi_resources(hwnd: HWND) {
    let dpi = get_window_dpi(hwnd);
    let (new_title, new_reg, new_bold) = create_ui_fonts(dpi);
    let new_icon = load_sprite_icon_sized(scale_px(46, dpi));

    let mut ui = UI_STATE.with(|c| c.get());
    let old_fonts = [ui.font_title, ui.font_regular, ui.font_bold];
    let old_icon = ui.header_icon;

    ui.font_title = new_title;
    ui.font_regular = new_reg;
    ui.font_bold = new_bold;
    ui.header_icon = new_icon;
    UI_STATE.with(|c| c.set(ui));

    apply_fonts_to_all();

    for f in old_fonts {
        if !f.0.is_null() {
            let _ = DeleteObject(f);
        }
    }
    if !old_icon.0.is_null() {
        let _ = DestroyIcon(old_icon);
    }
}

unsafe fn layout_controls(hwnd: HWND) {
    let mut ui = UI_STATE.with(|c| c.get());
    if !ui.ready {
        return;
    }

    let mut rc = RECT::default();
    if GetClientRect(hwnd, &mut rc).is_err() {
        return;
    }
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    if cw <= 0 || ch <= 0 {
        return;
    }

    let dpi = get_window_dpi(hwnd);
    let s = |px: i32| scale_px(px, dpi);

    let margin = s(16);
    let card_pad = s(16);
    let content_w = cw - margin * 2;

    let banner_top = s(12);
    let banner_h = s(68);
    let banner_rc = RECT {
        left: margin,
        top: banner_top,
        right: margin + content_w,
        bottom: banner_top + banner_h,
    };
    let icon_sz = s(46);
    let icon_x = banner_rc.left + s(16);
    let icon_y = banner_rc.top + (banner_h - icon_sz) / 2;
    let donate_btn_w = s(92);
    let donate_btn_h = s(30);
    let donate_btn_x = banner_rc.right - donate_btn_w - s(16);
    let donate_btn_y = banner_rc.top + (banner_h - donate_btn_h) / 2;
    let hdr_text_x = icon_x + icon_sz + s(14);
    let hdr_text_w = (donate_btn_x - hdr_text_x - s(12)).max(s(100));

    let is_domain_mode = ui.current_mode == UiMode::BlockSpecificDomain;

    let card1_top = banner_rc.bottom + s(12);
    let card1_h = if is_domain_mode { s(184) } else { s(144) };
    let card1_rc = RECT {
        left: margin,
        top: card1_top,
        right: margin + content_w,
        bottom: card1_top + card1_h,
    };

    let inner_x = card1_rc.left + card_pad;
    let inner_w = content_w - card_pad * 2;

    let radio_y = card1_rc.top + s(14);
    let radio1_w = s(255);
    let radio2_w = (inner_w - radio1_w - s(12)).max(s(220));

    let app_row_y = radio_y + s(34);
    let lbl_w = s(80);
    let browse_w = s(148);
    let row_h = s(28);
    let combo_drop_h = s(320);
    let combo_w = (inner_w - lbl_w - browse_w - s(10)).max(s(120));

    let domain_row_y = app_row_y + row_h + s(12);
    let edit_domain_w = (inner_w - lbl_w).max(s(120));

    let action_row_y = if is_domain_mode {
        domain_row_y + row_h + s(14)
    } else {
        app_row_y + row_h + s(14)
    };
    let apply_btn_w = s(168);
    let apply_btn_h = s(34);
    let chk_w = (inner_w - apply_btn_w - s(12)).max(s(140));

    let status_h = s(24);
    let status_y = ch - status_h - s(8);

    let card2_top = card1_rc.bottom + s(12);
    let card2_bottom = (status_y - s(8)).max(card2_top + s(150));
    let card2_rc = RECT {
        left: margin,
        top: card2_top,
        right: margin + content_w,
        bottom: card2_bottom,
    };

    let list_hdr_y = card2_rc.top + s(12);
    let btn_row_h = s(32);
    let btn_row_y = card2_rc.bottom - btn_row_h - s(12);

    let lv_y = list_hdr_y + s(24);
    let lv_h = (btn_row_y - lv_y - s(10)).max(s(60));

    // 先把最新坐标写回 Cell（无锁），再调用可能重入 wnd_proc 的各个 MoveWindow / ShowWindow
    ui.rects = CardLayoutRects {
        banner: banner_rc,
        icon_pos: POINT {
            x: icon_x,
            y: icon_y,
        },
        icon_size: icon_sz,
        card_top: card1_rc,
        card_bottom: card2_rc,
    };
    UI_STATE.with(|c| c.set(ui));

    let _ = MoveWindow(
        ui.lbl_hdr_title,
        hdr_text_x,
        banner_rc.top + s(11),
        hdr_text_w,
        s(24),
        true,
    );
    let _ = MoveWindow(
        ui.lbl_hdr_sub,
        hdr_text_x,
        banner_rc.top + s(38),
        hdr_text_w,
        s(20),
        true,
    );
    let _ = MoveWindow(
        ui.btn_donate,
        donate_btn_x,
        donate_btn_y,
        donate_btn_w,
        donate_btn_h,
        true,
    );

    let _ = MoveWindow(
        ui.radio_mode_all,
        inner_x,
        radio_y,
        radio1_w,
        s(24),
        true,
    );
    let _ = MoveWindow(
        ui.radio_mode_domain,
        inner_x + radio1_w + s(12),
        radio_y,
        radio2_w,
        s(24),
        true,
    );

    let _ = MoveWindow(ui.lbl_app, inner_x, app_row_y + s(4), lbl_w, s(22), true);
    let _ = MoveWindow(
        ui.combo_app,
        inner_x + lbl_w,
        app_row_y,
        combo_w,
        combo_drop_h,
        true,
    );
    SendMessageW(
        ui.combo_app,
        CB_SETDROPPEDWIDTH,
        WPARAM(combo_w.max(s(420)) as usize),
        LPARAM(0),
    );
    let _ = MoveWindow(
        ui.btn_browse,
        inner_x + lbl_w + combo_w + s(10),
        app_row_y,
        browse_w,
        row_h,
        true,
    );

    if is_domain_mode {
        let _ = MoveWindow(
            ui.lbl_domain,
            inner_x,
            domain_row_y + s(4),
            lbl_w,
            s(22),
            true,
        );
        let _ = MoveWindow(
            ui.edit_domain,
            inner_x + lbl_w,
            domain_row_y,
            edit_domain_w,
            row_h,
            true,
        );
        let _ = ShowWindow(ui.lbl_domain, SW_SHOW);
        let _ = ShowWindow(ui.edit_domain, SW_SHOW);
    } else {
        let _ = ShowWindow(ui.lbl_domain, SW_HIDE);
        let _ = ShowWindow(ui.edit_domain, SW_HIDE);
    }

    let _ = MoveWindow(
        ui.chk_restart,
        inner_x,
        action_row_y + s(5),
        chk_w,
        s(24),
        true,
    );
    let _ = MoveWindow(
        ui.btn_apply,
        inner_x + inner_w - apply_btn_w,
        action_row_y,
        apply_btn_w,
        apply_btn_h,
        true,
    );

    let _ = MoveWindow(ui.lbl_list_hdr, inner_x, list_hdr_y, inner_w, s(20), true);
    let _ = MoveWindow(ui.list_rules, inner_x, lv_y, inner_w, lv_h, true);

    let col0_w = s(115);
    let col1_w = s(210);
    let col2_w = (inner_w - col0_w - col1_w - s(4)).max(s(220));
    SendMessageW(
        ui.list_rules,
        LVM_SETCOLUMNWIDTH,
        WPARAM(2),
        LPARAM(col2_w as isize),
    );

    let b_toggle_w = s(144);
    let b_rem_w = s(196);
    let b_ref_w = s(92);
    let gap = s(10);

    let _ = MoveWindow(
        ui.btn_toggle,
        inner_x,
        btn_row_y,
        b_toggle_w,
        btn_row_h,
        true,
    );
    let _ = MoveWindow(
        ui.btn_remove,
        inner_x + b_toggle_w + gap,
        btn_row_y,
        b_rem_w,
        btn_row_h,
        true,
    );
    let _ = MoveWindow(
        ui.btn_refresh,
        inner_x + inner_w - b_ref_w,
        btn_row_y,
        b_ref_w,
        btn_row_h,
        true,
    );

    let _ = MoveWindow(ui.lbl_status, margin, status_y, content_w, status_h, true);
}

unsafe fn switch_mode(hwnd: HWND, new_mode: UiMode) {
    let mut ui = UI_STATE.with(|c| c.get());
    if ui.current_mode == new_mode {
        return;
    }
    ui.current_mode = new_mode;
    UI_STATE.with(|c| c.set(ui));

    match new_mode {
        UiMode::BlockAllNetwork => {
            SendMessageW(
                ui.radio_mode_all,
                BM_SETCHECK,
                WPARAM(BST_CHECKED.0 as usize),
                LPARAM(0),
            );
            SendMessageW(
                ui.radio_mode_domain,
                BM_SETCHECK,
                WPARAM(BST_UNCHECKED.0 as usize),
                LPARAM(0),
            );
            set_control_text(ui.btn_apply, "立即禁止联网");
        }
        UiMode::BlockSpecificDomain => {
            SendMessageW(
                ui.radio_mode_all,
                BM_SETCHECK,
                WPARAM(BST_UNCHECKED.0 as usize),
                LPARAM(0),
            );
            SendMessageW(
                ui.radio_mode_domain,
                BM_SETCHECK,
                WPARAM(BST_CHECKED.0 as usize),
                LPARAM(0),
            );
            set_control_text(ui.btn_apply, "立即屏蔽该网站");
        }
    }

    layout_controls(hwnd);
    let _ = InvalidateRect(hwnd, None, true);
    match new_mode {
        UiMode::BlockAllNetwork => set_status_message(
            StatusTone::Normal,
            "当前模式：完全禁止所选软件联网（选好软件后点击右侧「立即禁止联网」即可）",
        ),
        UiMode::BlockSpecificDomain => set_status_message(
            StatusTone::Normal,
            "当前模式：只禁止所选软件打开指定网站（电脑上的其他浏览器和软件不受影响）",
        ),
    }
}

unsafe fn set_status_message(tone: StatusTone, msg: &str) {
    let mut ui = UI_STATE.with(|c| c.get());
    ui.status_tone = tone;
    UI_STATE.with(|c| c.set(ui));

    if !ui.lbl_status.0.is_null() {
        set_control_text(ui.lbl_status, msg);
        let _ = InvalidateRect(ui.lbl_status, None, true);
        let _ = UpdateWindow(ui.lbl_status);
    }
}

unsafe fn add_or_select_custom_app(raw_path: &str) {
    match resolve_selected_target(raw_path) {
        Ok((exe_path, _)) => {
            let norm = normalize_path_for_compare(&exe_path);
            let raw_stem = Path::new(raw_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let is_lnk = raw_path.to_lowercase().ends_with(".lnk");
            let friendly = if is_lnk && !raw_stem.trim().is_empty() {
                raw_stem.trim().to_string()
            } else {
                friendly_name_from_path(&exe_path)
            };

            let combo_hwnd = UI_STATE.with(|c| c.get()).combo_app;
            let mut apps = get_installed_apps();

            let chosen_title = if let Some(existing_idx) = apps
                .iter()
                .position(|a| normalize_path_for_compare(&a.exe_path) == norm)
            {
                let name = apps[existing_idx].display_name.clone();
                SendMessageW(
                    combo_hwnd,
                    CB_SETCURSEL,
                    WPARAM(existing_idx + 1),
                    LPARAM(0),
                );
                name
            } else {
                apps.insert(
                    0,
                    InstalledApp {
                        display_name: friendly.clone(),
                        exe_path: exe_path.clone(),
                    },
                );
                set_installed_apps(apps.clone());
                rebuild_combo_items(combo_hwnd, &apps, Some(0));
                friendly
            };

            set_status_message(
                StatusTone::Normal,
                &format!("✓ 已选中软件「{}」，点击右侧按钮即可生效", chosen_title),
            );
        }
        Err(err) => {
            set_status_message(
                StatusTone::Warning,
                &format!("⚠ 请拖入或选择正确的软件图标（{}）", err.replace('\n', " ")),
            );
        }
    }
}

unsafe fn on_drop_files(hdrop: HDROP) {
    let needed = DragQueryFileW(hdrop, 0, None);
    if needed > 0 {
        let mut buf = vec![0u16; (needed + 1) as usize];
        let copied = DragQueryFileW(hdrop, 0, Some(&mut buf));
        if copied > 0 {
            let raw = String::from_utf16_lossy(&buf[..copied as usize]);
            DragFinish(hdrop);
            add_or_select_custom_app(&raw);
            return;
        }
    }
    DragFinish(hdrop);
}

unsafe fn open_app_picker_dialog(hwnd: HWND) {
    let Ok(dialog) =
        CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
    else {
        set_status_message(StatusTone::Error, "✗ 无法打开文件选择窗口。");
        return;
    };

    let filter_name_1 = to_wide("电脑软件或桌面快捷方式 (*.exe; *.lnk)");
    let filter_spec_1 = to_wide("*.exe;*.lnk");
    let filters = [COMDLG_FILTERSPEC {
        pszName: PCWSTR(filter_name_1.as_ptr()),
        pszSpec: PCWSTR(filter_spec_1.as_ptr()),
    }];

    let _ = dialog.SetFileTypes(&filters);
    let title = to_wide("请选择你要限制的软件（也可以直接选它的桌面快捷方式）");
    let _ = dialog.SetTitle(PCWSTR(title.as_ptr()));

    if let Ok(opts) = dialog.GetOptions() {
        let _ = dialog
            .SetOptions(opts | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_NODEREFERENCELINKS);
    }

    if dialog.Show(hwnd).is_ok() {
        if let Ok(item) = dialog.GetResult() {
            if let Ok(path_pwstr) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                let raw_str = path_pwstr.to_string().unwrap_or_default();
                windows::Win32::System::Com::CoTaskMemFree(Some(path_pwstr.0 as *const _));
                if !raw_str.is_empty() {
                    add_or_select_custom_app(&raw_str);
                }
            }
        }
    }
}

unsafe fn on_command(hwnd: HWND, id: usize, notif: u32) {
    match id {
        ID_RADIO_MODE_ALL => switch_mode(hwnd, UiMode::BlockAllNetwork),
        ID_RADIO_MODE_DOMAIN => switch_mode(hwnd, UiMode::BlockSpecificDomain),
        ID_COMBO_APP => {
            if notif == CBN_SELCHANGE {
                if let Some(app) = get_currently_selected_app() {
                    set_status_message(
                        StatusTone::Normal,
                        &format!("已选中软件「{}」", app.display_name),
                    );
                }
            }
        }
        ID_BTN_BROWSE => open_app_picker_dialog(hwnd),
        ID_BTN_DONATE => open_donate_window(hwnd),
        ID_BTN_APPLY => handle_apply_action(),
        ID_BTN_TOGGLE => handle_toggle_selected_rule(),
        ID_BTN_REMOVE => handle_remove_selected_rule(),
        ID_BTN_REFRESH => {
            populate_installed_apps_combo();
            reload_rules_into_listview(None);
            let rule_cnt = get_cached_rules().len();
            set_status_message(
                StatusTone::Normal,
                &format!("✓ 列表已刷新：当前共有 {} 条正在管理的软件限制。", rule_cnt),
            );
        }
        _ => {}
    }
}

unsafe fn get_currently_selected_app() -> Option<InstalledApp> {
    let combo_hwnd = UI_STATE.with(|c| c.get()).combo_app;
    let sel = SendMessageW(combo_hwnd, CB_GETCURSEL, WPARAM(0), LPARAM(0)).0;
    if sel >= 1 {
        let apps = get_installed_apps();
        apps.get((sel - 1) as usize).cloned()
    } else {
        None
    }
}

unsafe fn handle_apply_action() {
    let ui = UI_STATE.with(|c| c.get());
    let Some(selected_app) = get_currently_selected_app() else {
        set_status_message(
            StatusTone::Warning,
            "⚠ 请先在上方「选择软件」下拉列表里挑一个软件哦！",
        );
        SendMessageW(ui.combo_app, CB_SHOWDROPDOWN, WPARAM(1), LPARAM(0));
        return;
    };

    let mode = ui.current_mode;
    let domain_input = read_control_text(ui.edit_domain);
    let auto_restart = SendMessageW(ui.chk_restart, BM_GETCHECK, WPARAM(0), LPARAM(0)).0
        == BST_CHECKED.0 as isize;

    if mode == UiMode::BlockSpecificDomain && domain_input.trim().is_empty() {
        set_status_message(
            StatusTone::Warning,
            "⚠ 请在「屏蔽网站」框里输入不想让它访问的网址（比如 baidu.com）",
        );
        return;
    }

    set_status_message(
        StatusTone::Normal,
        &format!(
            "正在为「{}」应用限制设置，请稍候...",
            selected_app.display_name
        ),
    );

    let res = match mode {
        UiMode::BlockAllNetwork => {
            block_app_all_network(&selected_app.display_name, &selected_app.exe_path)
        }
        UiMode::BlockSpecificDomain => block_app_specific_domains(
            &selected_app.display_name,
            &selected_app.exe_path,
            &domain_input,
        ),
    };

    let outcome = match res {
        Ok(o) => o,
        Err(err) => {
            set_status_message(
                StatusTone::Error,
                &format!("✗ {}", err.replace('\n', " ")),
            );
            return;
        }
    };

    let (summary, rule_name) = match outcome {
        UpsertOutcome::Created { summary, rule_name } => (summary, rule_name),
        UpsertOutcome::UpdatedExisting { summary, rule_name } => (summary, rule_name),
    };

    reload_rules_into_listview(Some(&rule_name));

    if auto_restart {
        set_status_message(
            StatusTone::Normal,
            &format!(
                "✓ {}，正在帮你自动重启「{}」使设置立即生效...",
                summary, selected_app.display_name
            ),
        );
        match restart_or_start_program(&selected_app.exe_path) {
            Ok(rep) => {
                let tail = if rep.closed_instances > 0 {
                    "已自动重启该软件，现在已经生效啦！"
                } else {
                    "已帮你启动该软件，限制已经生效啦！"
                };
                set_status_message(StatusTone::Success, &format!("✓ {}！{}", summary, tail));
            }
            Err(_) => {
                set_status_message(
                    StatusTone::Success,
                    &format!("✓ {}！（你可以手动重新打开一次该软件让它彻底生效）", summary),
                );
            }
        }
    } else {
        set_status_message(StatusTone::Success, &format!("✓ {}！", summary));
    }
}

unsafe fn get_selected_rule() -> Option<ManagedRule> {
    let lv = UI_STATE.with(|c| c.get()).list_rules;
    let idx = SendMessageW(
        lv,
        LVM_GETNEXTITEM,
        WPARAM(usize::MAX),
        LPARAM(LVNI_SELECTED as isize),
    )
    .0;
    if idx >= 0 {
        let rules = get_cached_rules();
        rules.get(idx as usize).cloned()
    } else {
        None
    }
}

unsafe fn handle_toggle_selected_rule() {
    let Some(rule) = get_selected_rule() else {
        set_status_message(
            StatusTone::Warning,
            "⚠ 请先在下方列表里点一下你要暂停或恢复的那一行软件哦",
        );
        return;
    };

    let target_enabled = !rule.enabled;
    match set_managed_rule_enabled(&rule.rule_name, target_enabled) {
        Ok(()) => {
            reload_rules_into_listview(Some(&rule.rule_name));
            if target_enabled {
                set_status_message(
                    StatusTone::Success,
                    &format!(
                        "✓ 已继续限制「{}」（{}）",
                        rule.app_title,
                        rule.scope.summary_text()
                    ),
                );
            } else {
                set_status_message(
                    StatusTone::Success,
                    &format!("✓ 已暂时恢复「{}」正常联网（随时可再点继续限制）", rule.app_title),
                );
            }
        }
        Err(err) => {
            set_status_message(StatusTone::Error, &format!("✗ {}", err));
        }
    }
}

unsafe fn handle_remove_selected_rule() {
    let Some(rule) = get_selected_rule() else {
        set_status_message(
            StatusTone::Warning,
            "⚠ 请先在下方列表里点一下你要恢复正常联网的那一行软件哦",
        );
        return;
    };

    match delete_managed_rule(&rule.rule_name) {
        Ok(()) => {
            reload_rules_into_listview(None);
            set_status_message(
                StatusTone::Success,
                &format!("✓ 已解除限制，「{}」现在已经恢复正常联网啦！", rule.app_title),
            );
        }
        Err(err) => {
            set_status_message(StatusTone::Error, &format!("✗ {}", err));
        }
    }
}

unsafe fn reload_rules_into_listview(select_rule_name: Option<&str>) {
    match list_managed_rules() {
        Ok(rules) => {
            let lv = UI_STATE.with(|c| c.get()).list_rules;
            SendMessageW(lv, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));

            let mut highlight_index: Option<i32> = None;

            for (idx, r) in rules.iter().enumerate() {
                let status_str = if r.enabled {
                    "● 正在限制"
                } else {
                    "○ 已暂停"
                };
                let mut col0 = to_wide(status_str);
                let item = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: idx as i32,
                    iSubItem: 0,
                    stateMask: LVIS_SELECTED,
                    pszText: PWSTR(col0.as_mut_ptr()),
                    ..Default::default()
                };
                let inserted = SendMessageW(
                    lv,
                    LVM_INSERTITEMW,
                    WPARAM(0),
                    LPARAM(&item as *const LVITEMW as isize),
                )
                .0 as i32;

                if inserted >= 0 {
                    let mut col1 = to_wide(&r.app_title);
                    let sub1 = LVITEMW {
                        iSubItem: 1,
                        pszText: PWSTR(col1.as_mut_ptr()),
                        ..Default::default()
                    };
                    SendMessageW(
                        lv,
                        LVM_SETITEMTEXTW,
                        WPARAM(inserted as usize),
                        LPARAM(&sub1 as *const LVITEMW as isize),
                    );

                    let summary_txt = r.scope.summary_text();
                    let mut col2 = to_wide(&summary_txt);
                    let sub2 = LVITEMW {
                        iSubItem: 2,
                        pszText: PWSTR(col2.as_mut_ptr()),
                        ..Default::default()
                    };
                    SendMessageW(
                        lv,
                        LVM_SETITEMTEXTW,
                        WPARAM(inserted as usize),
                        LPARAM(&sub2 as *const LVITEMW as isize),
                    );

                    if let Some(target_name) = select_rule_name {
                        if r.rule_name.eq_ignore_ascii_case(target_name) {
                            highlight_index = Some(inserted);
                        }
                    }
                }
            }

            if let Some(sel_row) = highlight_index {
                let flags = LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0);
                let state_item = LVITEMW {
                    mask: LVIF_STATE,
                    state: flags,
                    stateMask: flags,
                    ..Default::default()
                };
                SendMessageW(
                    lv,
                    LVM_SETITEMSTATE,
                    WPARAM(sel_row as usize),
                    LPARAM(&state_item as *const LVITEMW as isize),
                );
                SendMessageW(
                    lv,
                    LVM_ENSUREVISIBLE,
                    WPARAM(sel_row as usize),
                    LPARAM(BOOL(0).0 as isize),
                );
            }

            set_cached_rules(rules);
        }
        Err(err) => {
            set_status_message(
                StatusTone::Error,
                &format!("读取列表遇到问题：{}", err.replace('\n', " ")),
            );
        }
    }
}

/// 打开内置微信赞赏收款码小窗口（免联网，收款码直接内嵌在单文件资源中）
unsafe fn open_donate_window(parent_hwnd: HWND) {
    let existing = DONATE_WND.with(|c| c.get());
    if !existing.0.is_null() && IsWindow(existing).as_bool() {
        let _ = ShowWindow(existing, SW_SHOW);
        let _ = SetForegroundWindow(existing);
        return;
    }

    let Ok(hinst) = GetModuleHandleW(None) else {
        return;
    };
    let class_name = w!("NetSpriteDonateWnd");

    if !DONATE_CLASS_REG.with(|c| c.get()) {
        let app_icon = LoadImageW(
            hinst,
            PCWSTR(1usize as *const u16),
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        )
        .map(|h| HICON(h.0))
        .unwrap_or_default();

        let wc = WNDCLASSW {
            lpfnWndProc: Some(donate_wnd_proc),
            hInstance: hinst.into(),
            hIcon: app_icon,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: CreateSolidBrush(COL_CARD_BG),
            lpszClassName: class_name,
            ..Default::default()
        };
        if RegisterClassW(&wc) != 0 {
            DONATE_CLASS_REG.with(|c| c.set(true));
        }
    }

    let dpi = get_window_dpi(parent_hwnd);
    let win_w = scale_px(336, dpi);
    let win_h = scale_px(476, dpi);

    // 居中显示在主窗口上方
    let mut prc = RECT::default();
    let (x, y) = if GetWindowRect(parent_hwnd, &mut prc).is_ok() {
        let px = prc.left + ((prc.right - prc.left) - win_w) / 2;
        let py = prc.top + ((prc.bottom - prc.top) - win_h) / 2;
        (px.max(20), py.max(20))
    } else {
        (CW_USEDEFAULT, CW_USEDEFAULT)
    };

    let title = to_wide("断网小精灵 — 赞赏支持");
    if let Ok(dwnd) = CreateWindowExW(
        Default::default(),
        class_name,
        PCWSTR(title.as_ptr()),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        x,
        y,
        win_w,
        win_h,
        parent_hwnd,
        None,
        hinst,
        None,
    ) {
        DONATE_WND.with(|c| c.set(dwnd));
        let _ = ShowWindow(dwnd, SW_SHOW);
        let _ = UpdateWindow(dwnd);
    }
}

unsafe extern "system" fn donate_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            if let Ok(hinst) = GetModuleHandleW(None) {
                if let Ok(handle) = LoadImageW(
                    hinst,
                    PCWSTR(2usize as *const u16),
                    IMAGE_BITMAP,
                    0,
                    0,
                    LR_DEFAULTCOLOR,
                ) {
                    DONATE_BMP.with(|c| c.set(HBITMAP(handle.0)));
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            // 按 ESC 快捷关闭赞赏窗口
            if wparam.0 == 0x1B {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let cw = rc.right - rc.left;
            let ch = rc.bottom - rc.top;

            let bg_brush = CreateSolidBrush(COL_CARD_BG);
            FillRect(hdc, &rc, bg_brush);
            let _ = DeleteObject(bg_brush);

            let dpi = get_window_dpi(hwnd);
            let hbmp = DONATE_BMP.with(|c| c.get());
            let mut bottom_of_img = scale_px(370, dpi);

            if !hbmp.0.is_null() {
                let mut bm = BITMAP::default();
                let got = GetObjectW(
                    hbmp,
                    std::mem::size_of::<BITMAP>() as i32,
                    Some(&mut bm as *mut BITMAP as *mut _),
                );
                if got > 0 && bm.bmWidth > 0 && bm.bmHeight > 0 {
                    let pad = scale_px(18, dpi);
                    let max_w = (cw - pad * 2).max(100);
                    let max_h = (ch - scale_px(64, dpi)).max(120);
                    let scale_w = max_w as f32 / bm.bmWidth as f32;
                    let scale_h = max_h as f32 / bm.bmHeight as f32;
                    let ratio = scale_w.min(scale_h);
                    let dst_w = (bm.bmWidth as f32 * ratio).round() as i32;
                    let dst_h = (bm.bmHeight as f32 * ratio).round() as i32;
                    let dst_x = (cw - dst_w) / 2;
                    let dst_y = scale_px(14, dpi);
                    bottom_of_img = dst_y + dst_h;

                    let mem_dc = CreateCompatibleDC(hdc);
                    let old_obj = SelectObject(mem_dc, hbmp);
                    SetStretchBltMode(hdc, HALFTONE);
                    let _ = StretchBlt(
                        hdc,
                        dst_x,
                        dst_y,
                        dst_w,
                        dst_h,
                        mem_dc,
                        0,
                        0,
                        bm.bmWidth,
                        bm.bmHeight,
                        SRCCOPY,
                    );
                    SelectObject(mem_dc, old_obj);
                    let _ = DeleteDC(mem_dc);
                }
            }

            let ui = UI_STATE.with(|c| c.get());
            let old_font = if !ui.font_regular.0.is_null() {
                Some(SelectObject(hdc, ui.font_regular))
            } else {
                None
            };
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COL_TEXT_MUTED);
            let mut text_rc = RECT {
                left: scale_px(12, dpi),
                top: bottom_of_img + scale_px(6, dpi),
                right: cw - scale_px(12, dpi),
                bottom: ch - scale_px(8, dpi),
            };
            let mut tip = to_wide("觉得顺手的话，欢迎微信扫码请作者喝杯咖啡～");
            let tip_len = tip.len().saturating_sub(1);
            let _ = DrawTextW(
                hdc,
                &mut tip[..tip_len],
                &mut text_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            if let Some(of) = old_font {
                SelectObject(hdc, of);
            }

            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            let old_bmp = DONATE_BMP.with(|c| {
                let b = c.get();
                c.set(HBITMAP::default());
                b
            });
            if !old_bmp.0.is_null() {
                let _ = DeleteObject(old_bmp);
            }
            DONATE_WND.with(|c| c.set(HWND::default()));
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
