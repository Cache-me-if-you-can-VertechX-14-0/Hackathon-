"""GhostPaper desktop app: runs the same local server inside a native window.

Usage (installed app or `python -m ghostpaper.desktop`):
    GhostPaper.exe                    local central workspace (created on first run)
    GhostPaper.exe --kiosk            full-screen window, close needs confirmation
    GhostPaper.exe --browser          use the system browser instead of a native window
    GhostPaper.exe offline --bundle transfer.json --code <code>   offline centre
Any other ghostpaper command (init, benchmark, import-bank, ...) also works.
"""
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path

APP_NAME = 'GhostPaper'
UI_COMMANDS = {'serve', 'offline'}


def app_base_dir():
    """One folder holds everything: next to GhostPaper.exe, or the project folder when run from source.
    Override with the GHOSTPAPER_HOME environment variable. Falls back to the per-user data
    folder only if the chosen folder is read-only (e.g. installed under Program Files)."""
    override = os.environ.get('GHOSTPAPER_HOME')
    if override:
        base = Path(override)
    elif getattr(sys, 'frozen', False):
        base = Path(sys.executable).resolve().parent
    else:
        base = Path(__file__).resolve().parent.parent
    try:
        base.mkdir(parents=True, exist_ok=True)
        probe = base / '.write_test'
        probe.write_text('x')
        probe.unlink()
        return base
    except OSError:
        if os.name == 'nt':
            fallback = Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local')
        elif sys.platform == 'darwin':
            fallback = Path.home() / 'Library' / 'Application Support'
        else:
            fallback = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local' / 'share')
        fallback = fallback / APP_NAME
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _pop_flag(argv, flag):
    if flag in argv:
        argv.remove(flag)
        return True
    return False


def _free_port(preferred):
    import socket
    for port in (preferred, 0):
        with socket.socket() as s:
            try:
                s.bind(('127.0.0.1', port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError('No free local port available.')


def _open_folder(path):
    path = str(path)
    if os.name == 'nt':
        os.startfile(path)  # noqa: S606 - local folder chosen by the app
    elif sys.platform == 'darwin':
        os.system(f'open "{path}"')
    else:
        os.system(f'xdg-open "{path}"')


class ExamWindowApi:
    """Native (monitor-level) full screen for candidates; exposed to the page as window.pywebview.api."""
    def __init__(self):
        self.window = None
        self.fs = False

    def enter_fullscreen(self):
        if self.window and not self.fs:
            self.window.toggle_fullscreen()
            self.fs = True
        try:
            self.window.on_top = True  # keep above other apps while the exam runs
        except Exception:
            pass
        return True

    def exit_fullscreen(self):
        if self.window and self.fs:
            self.window.toggle_fullscreen()
            self.fs = False
        try:
            self.window.on_top = False
        except Exception:
            pass
        return True


def make_launcher(kiosk, use_browser):
    def launch(app, args, store):
        from werkzeug.serving import make_server
        port = _free_port(args.port)
        server = make_server('127.0.0.1', port, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f'http://127.0.0.1:{port}'
        for _ in range(50):  # wait until the server answers
            try:
                urllib.request.urlopen(url + '/', timeout=0.5)
                break
            except urllib.error.HTTPError:
                break  # any HTTP response means the server is up
            except Exception:
                time.sleep(0.1)
        data_dir = Path(args.data).resolve()
        try:
            if use_browser:
                raise ImportError('browser mode requested')
            import webview
            from webview.menu import Menu, MenuAction
            try:
                webview.settings['ALLOW_DOWNLOADS'] = True  # result/bundle exports
            except Exception:
                pass
            exam_api = ExamWindowApi()
            window = webview.create_window(
                'GhostPaper', url, width=1360, height=860, min_size=(1000, 650),
                fullscreen=kiosk, confirm_close=kiosk, text_select=True, js_api=exam_api)
            exam_api.window = window
            exam_api.fs = bool(kiosk)
            menu = [Menu('Help', [
                MenuAction('Open data folder (credentials)', lambda: _open_folder(data_dir)),
            ])]
            webview.start(menu=menu, private_mode=False,
                          storage_path=str(data_dir / 'webview'))
        except ImportError:
            import webbrowser
            print('Opening in your default browser:', url)
            webbrowser.open(url)
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
        finally:
            server.shutdown()
    return launch


def main():
    argv = sys.argv[1:]
    kiosk = _pop_flag(argv, '--kiosk')
    use_browser = _pop_flag(argv, '--browser')
    data = app_base_dir()
    if sys.stdout is None or sys.stderr is None:  # windowed EXE has no console
        log = open(data / 'ghostpaper.log', 'a', encoding='utf-8', buffering=1)
        sys.stdout = sys.stdout or log
        sys.stderr = sys.stderr or log
    command = argv[0] if argv and not argv[0].startswith('-') else 'serve'
    if '--data' not in argv:
        argv += ['--data', str(data / ('runtime-offline' if command == 'offline' else 'runtime'))]
    if command in UI_COMMANDS:
        if '--no-browser' not in argv:
            argv.append('--no-browser')
        if command == 'serve' and '--quick-demo' not in argv:
            argv.append('--quick-demo')  # synthetic demo workspace, as the original launcher does
    sys.argv = ['ghostpaper'] + argv
    from . import __main__ as entry
    if command in UI_COMMANDS:
        entry.LAUNCHER = make_launcher(kiosk, use_browser)
    try:
        entry.main()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        print(f'ERROR: {type(exc).__name__}: {exc}', file=sys.stderr)
        try:
            import ctypes
            if os.name == 'nt':
                ctypes.windll.user32.MessageBoxW(0, f'{type(exc).__name__}: {exc}', 'GhostPaper', 0x10)
        except Exception:
            pass
        sys.exit(1)


if __name__ == '__main__':
    main()
