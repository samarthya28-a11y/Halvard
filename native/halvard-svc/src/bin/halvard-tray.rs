//! Windows tray monitor: Sentinel Monolith icon, balloon pop-ups, and a small right-click menu.
//! On non-Windows this binary is a stub so `cargo test` stays green on Linux.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        if let Err(_e) = win::run() {
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("halvard-tray is the Windows tray monitor. Alert parsing is covered by cargo test.");
    }
}

#[cfg(windows)]
mod win {
    use halvard_svc::tray_alerts::{
        alerts_from_lines, console_port_from_config, console_url, default_guard_log, menu_status, test_alert, tooltip, Alert,
        BalloonIcon, Deduper, GuardServiceState, LogTailer, ServiceWatch,
    };
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::time::Instant;
    use windows_sys::core::PCWSTR;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
        GetMessageW, GetWindowLongPtrW, LoadIconW, LoadImageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetTimer,
        SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, HICON, HMENU, IMAGE_ICON,
        LR_DEFAULTSIZE, LR_LOADFROMFILE, MF_DISABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP,
        WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
    };

    const TRAY_MSG: u32 = WM_APP + 1;
    const TIMER_ID: usize = 1;
    const ID_CONSOLE: usize = 101;
    const ID_TEST: usize = 102;
    const ID_LOG: usize = 103;
    const ID_EXIT: usize = 104;
    const MUTEX_NAME: &str = "Local\\HalvardTraySingleton";

    struct App {
        hwnd: HWND,
        icon: HICON,
        tailer: LogTailer,
        deduper: Deduper,
        watch: ServiceWatch,
    }

    pub fn run() -> Result<(), String> {
        unsafe {
            let mutex_name = wide(MUTEX_NAME);
            let mutex = CreateMutexW(null(), 1, mutex_name.as_ptr());
            if mutex.is_null() {
                return Err("could not create the tray mutex".into());
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(mutex);
                return Ok(());
            }

            let class = wide("HalvardTrayWnd");
            let hinst = GetModuleHandleW(null());
            let wc = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: load_icon(),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class.as_ptr(),
            };
            if RegisterClassW(&wc) == 0 {
                CloseHandle(mutex);
                return Err("could not register the tray window class".into());
            }
            let title = wide("Halvard Guard");
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                CloseHandle(mutex);
                return Err("could not create the tray window".into());
            }

            let mut app = Box::new(App {
                hwnd,
                icon: load_icon(),
                tailer: LogTailer::new(default_guard_log()),
                deduper: Deduper::default(),
                watch: ServiceWatch::default(),
            });
            let ptr = app.as_mut() as *mut App;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);

            add_tray(ptr);
            let _ = app.tailer.poll(); // prime at EOF
            app.watch.observe(query_service());
            refresh_tip(ptr);
            SetTimer(hwnd, TIMER_ID, 1000, None);

            let mut msg = MSG {
                hwnd: null_mut(),
                message: 0,
                wParam: 0,
                lParam: 0,
                time: 0,
                pt: windows_sys::Win32::Foundation::POINT { x: 0, y: 0 },
            };
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            remove_tray(ptr);
            CloseHandle(mutex);
            drop(app);
            Ok(())
        }
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
        match msg {
            WM_TIMER if !ptr.is_null() => {
                tick(ptr);
                0
            }
            TRAY_MSG => {
                let ev = (lparam as u32) & 0xffff;
                if ev == WM_RBUTTONUP {
                    show_menu(hwnd, ptr);
                } else if ev == WM_LBUTTONDBLCLK {
                    open_console();
                }
                0
            }
            WM_COMMAND => {
                match wparam & 0xffff {
                    ID_CONSOLE => open_console(),
                    ID_TEST => {
                        if !ptr.is_null() {
                            balloon(ptr, &test_alert());
                        }
                    }
                    ID_LOG => open_guard_log(),
                    ID_EXIT => {
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                if !ptr.is_null() {
                    remove_tray(ptr);
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn tick(ptr: *mut App) {
        let app = &mut *ptr;
        let state = query_service();
        if let Some(alert) = app.watch.observe(state) {
            balloon(ptr, &alert);
        }
        refresh_tip(ptr);
        let lines = app.tailer.poll();
        let now = Instant::now();
        for alert in alerts_from_lines(&lines, &mut app.deduper, now) {
            balloon(ptr, &alert);
        }
    }

    unsafe fn add_tray(ptr: *mut App) {
        let app = &*ptr;
        let mut nid = nid_base(app);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = TRAY_MSG;
        nid.hIcon = app.icon;
        copy_wide(&mut nid.szTip, tooltip(app.watch.is_protected()));
        Shell_NotifyIconW(NIM_ADD, &nid);
    }

    unsafe fn remove_tray(ptr: *mut App) {
        let app = &*ptr;
        let nid = nid_base(app);
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    unsafe fn refresh_tip(ptr: *mut App) {
        let app = &*ptr;
        let mut nid = nid_base(app);
        nid.uFlags = NIF_TIP | NIF_ICON;
        nid.hIcon = app.icon;
        copy_wide(&mut nid.szTip, tooltip(app.watch.is_protected()));
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    unsafe fn balloon(ptr: *mut App, alert: &Alert) {
        let app = &*ptr;
        let mut nid = nid_base(app);
        nid.uFlags = NIF_INFO | NIF_ICON | NIF_TIP | NIF_MESSAGE;
        nid.uCallbackMessage = TRAY_MSG;
        nid.hIcon = app.icon;
        copy_wide(&mut nid.szTip, tooltip(app.watch.is_protected()));
        copy_wide(&mut nid.szInfoTitle, &alert.title);
        copy_wide(&mut nid.szInfo, &alert.body);
        nid.dwInfoFlags = match alert.icon {
            BalloonIcon::Error => NIIF_ERROR,
            BalloonIcon::Warning => NIIF_WARNING,
            BalloonIcon::Info => NIIF_INFO,
        };
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    unsafe fn nid_base(app: &App) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = app.hwnd;
        nid.uID = 1;
        nid
    }

    unsafe fn show_menu(hwnd: HWND, ptr: *mut App) {
        let protected = if ptr.is_null() { false } else { (*ptr).watch.is_protected() };
        let menu: HMENU = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let header = wide(menu_status(protected));
        AppendMenuW(menu, MF_STRING | MF_DISABLED | MF_GRAYED, 100, header.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let c = wide("Open Halvard Console");
        let t = wide("Send Test Alert Pop-up");
        let l = wide("Open Guard Log");
        let e = wide("Exit Tray Monitor");
        AppendMenuW(menu, MF_STRING, ID_CONSOLE, c.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_TEST, t.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_LOG, l.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, ID_EXIT, e.as_ptr());
        let mut pt = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, null());
        DestroyMenu(menu);
    }

    unsafe fn load_icon() -> HICON {
        let installed = PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()))
            .join("Halvard")
            .join("halvard.ico");
        if installed.is_file() {
            let w = wide_os(installed.as_os_str());
            let h = LoadImageW(null_mut(), w.as_ptr(), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE);
            if !h.is_null() {
                return h as HICON;
            }
        }
        let hinst = GetModuleHandleW(null());
        let embedded = LoadIconW(hinst, 1 as PCWSTR);
        if !embedded.is_null() {
            return embedded;
        }
        LoadIconW(null_mut(), 32512 as PCWSTR) // IDI_APPLICATION
    }

    fn query_service() -> GuardServiceState {
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return GuardServiceState::Other;
            }
            let name = wide("HalvardGuard");
            let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return GuardServiceState::Missing;
            }
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let ok = QueryServiceStatus(svc, &mut status);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return GuardServiceState::Other;
            }
            match status.dwCurrentState {
                SERVICE_RUNNING => GuardServiceState::Running,
                SERVICE_STOPPED | SERVICE_STOP_PENDING => GuardServiceState::Stopped,
                _ => GuardServiceState::Other,
            }
        }
    }

    fn open_console() {
        let (url, data_dir, setup) = console_launch_info();
        if !console_listening(&url) {
            if let Some(setup) = setup {
                let mut cmd = std::process::Command::new(setup);
                cmd.args(["console", "--data", &data_dir, "--open"]);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x08000000;
                    const DETACHED_PROCESS: u32 = 0x00000008;
                    cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
                }
                let _ = cmd.spawn();
                return;
            }
        }
        shell_open(&url);
    }

    fn console_listening(url: &str) -> bool {
        let port = url
            .trim_start_matches("http://127.0.0.1:")
            .trim_end_matches('/')
            .parse::<u16>()
            .unwrap_or(8470);
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_millis(250),
        )
        .is_ok()
    }

    fn console_launch_info() -> (String, String, Option<PathBuf>) {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        let data = PathBuf::from(&local).join("Halvard");
        let cfg = data.join("halvard.json");
        let port = std::fs::read_to_string(&cfg).ok().map(|t| console_port_from_config(&t)).unwrap_or(8470);
        let setup = PathBuf::from(&local).join("Programs").join("Halvard").join("HalvardSetup.exe");
        let setup = if setup.is_file() { Some(setup) } else { None };
        (console_url(port), data.display().to_string(), setup)
    }

    fn open_guard_log() {
        let log = default_guard_log();
        if log.is_file() {
            shell_open(&log.display().to_string());
        } else if let Some(dir) = log.parent() {
            let _ = std::fs::create_dir_all(dir);
            shell_open(&dir.display().to_string());
        }
    }

    fn shell_open(target: &str) {
        unsafe {
            use windows_sys::Win32::UI::Shell::ShellExecuteW;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
            let op = wide("open");
            let t = wide(target);
            ShellExecuteW(null_mut(), op.as_ptr(), t.as_ptr(), null(), null(), SW_SHOWNORMAL);
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }
    fn wide_os(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
    fn copy_wide(dst: &mut [u16], s: &str) {
        let w: Vec<u16> = OsStr::new(s).encode_wide().collect();
        let n = w.len().min(dst.len().saturating_sub(1));
        dst[..n].copy_from_slice(&w[..n]);
        if n < dst.len() {
            dst[n] = 0;
        }
    }

    #[allow(dead_code)]
    fn _keep_types(_: SC_HANDLE, _: &Path) {}
}
