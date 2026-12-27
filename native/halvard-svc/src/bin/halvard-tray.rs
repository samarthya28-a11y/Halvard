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
        alerts_from_lines, console_launch_from_config, console_unavailable_alert, default_guard_log, menu_status,
        setup_exe_candidates, test_alert, tooltip, Alert, BalloonIcon, ConsoleLaunch, Deduper, GuardServiceState, LogTailer,
        ServiceWatch,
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
        GetMessageW, GetWindowLongPtrW, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        SetTimer, SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, HICON, HMENU,
        IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE, MF_DISABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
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
                    open_console(hwnd, ptr);
                }
                0
            }
            WM_COMMAND => {
                match wparam & 0xffff {
                    ID_CONSOLE => open_console(hwnd, ptr),
                    ID_TEST => {
                        if !ptr.is_null() {
                            balloon(ptr, &test_alert());
                        }
                    }
                    ID_LOG => open_guard_log(hwnd, ptr),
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
        PostMessageW(hwnd, WM_NULL, 0, 0);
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

    fn open_console(hwnd: HWND, ptr: *mut App) {
        let launch = console_launch_info();
        if !launch.runs_console {
            if shell_open(hwnd, &launch.url) {
                return;
            }
            note(ptr, "Halvard could not open the joined console address in the browser.");
            return;
        }
        if !console_listening(launch.port) {
            match start_local_console(hwnd, &launch) {
                Ok(()) => {
                    if !wait_until_listening(launch.port, 40) {
                        note(
                            ptr,
                            "Halvard tried to start the console, but it did not begin listening. If Windows asked for Administrator, approve that prompt and try Open Halvard Console again.",
                        );
                    }
                }
                Err(why) => note(ptr, &why),
            }
        }
        if console_listening(launch.port) {
            if !shell_open(hwnd, &launch.url) {
                note(ptr, &format!("The console is running at {}, but the browser did not open. Paste that address into the browser.", launch.url));
            }
        } else if !launch.url.is_empty() {
            let _ = shell_open(hwnd, &launch.url);
        }
    }

    fn start_local_console(hwnd: HWND, launch: &ConsoleLaunch) -> Result<(), String> {
        let data_dir = if launch.data_dir.is_empty() {
            PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("Halvard")
        } else {
            PathBuf::from(&launch.data_dir)
        };
        if !data_dir.join("halvard.json").is_file() {
            return Err("Halvard Console is not installed for this user. Run HalvardSetup.exe, finish setup, then open the console from the tray.".into());
        }
        let Some(setup) = find_setup_exe(&launch.install_dir) else {
            return Err("HalvardSetup.exe was not found. Run HalvardSetup.exe once to install the console, then try again.".into());
        };
        let params = format!("console --data \"{}\"", data_dir.display());
        if shell_execute(hwnd, "open", &setup.display().to_string(), Some(&params)) {
            return Ok(());
        }
        // 0.12.2 HalvardSetup.exe asks for Administrator. CreateProcess fails silently; ShellExecute "runas" shows the UAC prompt.
        if shell_execute(hwnd, "runas", &setup.display().to_string(), Some(&params)) {
            return Ok(());
        }
        Err("Windows did not start Halvard Console. Approve the Administrator prompt if it appears, or run HalvardSetup.exe and finish setup.".into())
    }

    fn find_setup_exe(install_dir: &str) -> Option<PathBuf> {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        setup_exe_candidates(install_dir, &local, &pf).into_iter().find(|p| p.is_file())
    }

    fn console_listening(port: u16) -> bool {
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_millis(250),
        )
        .is_ok()
    }

    fn wait_until_listening(port: u16, tries: u32) -> bool {
        for _ in 0..tries {
            if console_listening(port) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        console_listening(port)
    }

    fn console_launch_info() -> ConsoleLaunch {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        let default_data = PathBuf::from(&local).join("Halvard");
        let mut launch = std::fs::read_to_string(default_data.join("halvard.json"))
            .ok()
            .map(|t| console_launch_from_config(&t))
            .unwrap_or_else(|| console_launch_from_config(""));
        if launch.data_dir.is_empty() {
            launch.data_dir = default_data.display().to_string();
        }
        launch
    }

    fn open_guard_log(hwnd: HWND, ptr: *mut App) {
        let log = default_guard_log();
        if log.is_file() {
            // .log is often associated with a PDF reader. guard.log is plain text, so open it in Notepad.
            if !open_text_file(hwnd, &log.display().to_string()) {
                note(ptr, &format!("Could not open {}. Run: notepad \"{}\"", log.display(), log.display()));
            }
            return;
        }
        if let Some(dir) = log.parent() {
            let _ = std::fs::create_dir_all(dir);
            if dir.is_dir() && shell_open(hwnd, &dir.display().to_string()) {
                note(ptr, "guard.log is not there yet. The Halvard folder was opened instead.");
                return;
            }
        }
        note(ptr, r"Could not open C:\ProgramData\Halvard\guard.log. The guard writes that file after it starts.");
    }

    fn note(ptr: *mut App, detail: &str) {
        if !ptr.is_null() {
            unsafe { balloon(ptr, &console_unavailable_alert(detail)) }
        }
    }

    fn shell_open(hwnd: HWND, target: &str) -> bool {
        shell_execute(hwnd, "open", target, None)
    }

    fn open_text_file(hwnd: HWND, path: &str) -> bool {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = format!(r"{windir}\System32\notepad.exe");
        let params = format!("\"{path}\"");
        shell_execute(hwnd, "open", &notepad, Some(&params))
    }

    fn shell_execute(hwnd: HWND, verb: &str, file: &str, params: Option<&str>) -> bool {
        unsafe {
            use windows_sys::Win32::UI::Shell::ShellExecuteW;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
            let op = wide(verb);
            let t = wide(file);
            let p = params.map(wide);
            let p_ptr = p.as_ref().map(|v| v.as_ptr()).unwrap_or(null());
            let rc = ShellExecuteW(hwnd, op.as_ptr(), t.as_ptr(), p_ptr, null(), SW_SHOWNORMAL);
            (rc as isize) > 32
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
