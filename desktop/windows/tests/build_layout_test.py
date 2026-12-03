"""Check native build inputs without requiring Visual Studio or third-party packages."""

from pathlib import Path, PureWindowsPath
import importlib.util
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
NS = {"ms": "http://schemas.microsoft.com/developer/msbuild/2003"}


def project(name):
    return ET.parse(ROOT / name).getroot()


def object_collisions(tree, configuration):
    objects = {}
    collisions = []
    for item in tree.findall("ms:ItemGroup/ms:ClCompile", NS):
        include = item.attrib["Include"].replace("\\", "/")
        excluded = {
            path.replace("\\", "/").casefold()
            for path in item.get("Exclude", "").split(";") if path
        }
        sources = sorted(ROOT.glob(include)) if "*" in include or "?" in include else [ROOT / include]
        for source in sources:
            relative = source.relative_to(ROOT).as_posix()
            if relative.casefold() in excluded:
                continue
            output = item.findtext("ms:ObjectFileName", default="$(IntDir)%(Filename).obj", namespaces=NS)
            output = (output.replace("$(IntDir)", "obj/" + configuration + "/")
                      .replace("$(Configuration)", configuration)
                      .replace("%(Filename)", source.stem).replace("%(Extension)", source.suffix)
                      .replace("\\", "/"))
            if output.endswith("/"):
                output += source.stem + ".obj"
            key = str(PureWindowsPath(output)).casefold()
            if key in objects:
                collisions.append((objects[key], relative, key))
            objects[key] = relative
    return collisions


class BuildLayoutTests(unittest.TestCase):
    def test_native_projects_have_no_case_insensitive_object_collisions(self):
        for path in sorted(ROOT.glob("*.vcxproj")):
            for configuration in ("Debug", "Release"):
                with self.subTest(project=path.name, configuration=configuration):
                    self.assertEqual(object_collisions(project(path.name), configuration), [])

    def test_object_collision_check_detects_encoding_collision(self):
        tree = project("TELIPHONES.vcxproj")
        vendor = tree.find("ms:ItemGroup/ms:ClCompile[@Include='third_party\\libvterm\\src\\encoding.c']", NS)
        override = vendor.find("ms:ObjectFileName", NS)
        if override is not None:
            vendor.remove(override)
        for configuration in ("Debug", "Release"):
            self.assertEqual(len(object_collisions(tree, configuration)), 1)
            first, second, _ = object_collisions(tree, configuration)[0]
            self.assertEqual({first, second}, {"third_party/libvterm/src/encoding.c", "src/core/Encoding.cpp"})

    def test_integrated_terminal_dependencies_and_native_cleanup_regression_are_registered(self):
        cmake = (ROOT / "CMakeLists.txt").read_text()
        for source in ("src/core/TerminalEmulator.cpp", "tests/terminal_emulator_tests.cpp",
                       "third_party/libvterm/src/vterm.c"):
            self.assertIn(source, cmake)
        project_sources = {
            item.attrib["Include"].replace("\\", "/")
            for item in project("TELIPHONES.vcxproj").findall("ms:ItemGroup/ms:ClCompile", NS)
        }
        self.assertIn("src/core/TerminalEmulator.cpp", project_sources)
        self.assertIn("third_party/libvterm/src/vterm.c", project_sources)
        session = (ROOT / "src/platform/SshSession.cpp").read_text()
        for contract in ("CreatePseudoConsole(", "ResizePseudoConsole(", "CancelSynchronousIo(",
                         "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"):
            self.assertIn(contract, session)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        # The integrated Console must use the existing authorized My PBXs SSH path.
        self.assertIn("StartManagedSshConsole(profile)", main)
        self.assertIn("CSshTerminalDlg", main)
        self.assertIn('preferences.managedSshTerminal != "external"', main)
        self.assertIn("tlp::win::OpenSsh(profile, session, preferences)", main)
        preferences = (ROOT / "src/core/Launchers.cpp").read_text()
        self.assertIn("managedSshTerminal", preferences)
        self.assertIn('return kConsoleDefault;', preferences)
        settings = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        self.assertIn('AddString(L"Console (Default)")', settings)
        native_host = (ROOT / "tests/ssh_native_host.cpp").read_text()
        native_test = (ROOT / "tests/ssh_native_check.py").read_text()
        self.assertIn("--production-console", native_host)
        self.assertIn("CONSOLE_INTERACTIVE=1", native_host)
        self.assertIn("test_production_embedded_console_pty_input_resize_and_disconnect", native_test)
        helper = project("SshConsole.vcxproj")
        helper_core = helper.find("ms:ItemGroup/ms:ClCompile[@Include='src\\core\\*.cpp']", NS)
        self.assertIsNotNone(helper_core)
        self.assertIn("src\\core\\TerminalEmulator.cpp", helper_core.get("Exclude", ""))
        window_tests = project("HealthWindowTests.vcxproj")
        window_core = window_tests.find("ms:ItemGroup/ms:ClCompile[@Include='src\\core\\*.cpp']", NS)
        self.assertIsNotNone(window_core)
        self.assertIn("src\\core\\ConnectProtection.cpp", window_core.get("Exclude", ""))
        self.assertIn("src\\core\\TerminalEmulator.cpp", window_core.get("Exclude", ""))
        self.assertIn("src\\core\\SshCrypto.cpp", window_core.get("Exclude", ""))
        terminal_dialog = (ROOT / "src/app/SshTerminalDlg.cpp").read_text()
        self.assertIn("key == VK_F4 && (flags & KF_ALTDOWN)", terminal_dialog)
        self.assertIn("TextAllForCopy()", terminal_dialog)
        self.assertIn('console_->WriteInput("clear\\r")', terminal_dialog)
        self.assertIn('L"Copied!"', terminal_dialog)
        self.assertIn('L"Copy failed"', terminal_dialog)
        self.assertIn("ShellPromptVisible", terminal_dialog)
        self.assertIn("HasTextClipboard(m_hWnd)", terminal_dialog)
        self.assertIn("OnPasteError", terminal_dialog)
        self.assertIn("maximumX = std::max", terminal_dialog)
        self.assertIn("maximumY = std::max", terminal_dialog)
        self.assertIn("GetFocus() != this", terminal_dialog)
        self.assertIn("inactivityTimedOut_ = false", terminal_dialog)
        disconnect = terminal_dialog.split("void CSshTerminalDlg::OnDisconnect()", 1)[1].split(
            "void CSshTerminalDlg::OnCancel()", 1
        )[0]
        self.assertNotIn("CDialogEx::OnOK()", disconnect)
        self.assertIn("terminalView_->EnableWindow(FALSE)", disconnect)
        self.assertIn("previous SSH session did not clean up", terminal_dialog)
        self.assertNotIn("StartHeartbeat", terminal_dialog)
        self.assertIn('footer += "." TELIPHONES_STRINGIFY(TELIPHONES_VERSION_BUILD);', terminal_dialog)
        self.assertIn("#if TELIPHONES_VERSION_BUILD_IS_ASSIGNED", terminal_dialog)
        self.assertIn('if (!console_) SetDlgItemText(IDC_SSH_TERMINAL_STATUS, L"Disconnected");', disconnect)
        terminal_tests = (ROOT / "tests/terminal_emulator_tests.cpp").read_text()
        self.assertIn("fragmentedMode.Feed(\"\\x1b[?104\")", terminal_tests)
        self.assertIn("combined DEC mode resets", terminal_tests)
        parity = (ROOT / "tests/CONSOLE-PARITY.md").read_text()
        for feature in ("32,767-row scrollback", "Heartbeat ping/pong", "Session replacement notification",
                        "Native verification required", "release date footer"):
            self.assertIn(feature, parity)
        self.assertIn("ScheduleAutomaticReconnect", terminal_dialog)
        self.assertIn("automaticReconnectAttempts_ < 5", terminal_dialog)
        self.assertIn('SetTimer(2, 1500', terminal_dialog)
        self.assertIn('L"Session timed out after 30 minutes of inactivity"', terminal_dialog)
        self.assertIn("TELIPHONES_VERSION_BUILD", terminal_dialog)
        terminal_core = (ROOT / "src/core/TerminalEmulator.cpp").read_text()
        self.assertIn("TextAllForCopy() const", terminal_core)
        self.assertIn("nextContinues", terminal_core)
        helper_session = (ROOT / "src/platform/SshSession.cpp").read_text()
        self.assertIn("state->replacementKey = profile.id;", helper_session)
        self.assertIn("session->embedded && session->replacementKey == state->replacementKey", helper_session)
        self.assertIn('"ProxyJump none\\nServerAliveInterval 15\\nServerAliveCountMax 2', helper_session)
        self.assertNotIn("SendHealthProbe", helper_session)
        self.assertIn('if (embedded) commandArgs.push_back("-tt");', helper_session)
        self.assertIn("state->sshLog = Widen(testLogPath);", helper_session)
        self.assertIn("testLogPath != logPath", helper_session)
        self.assertIn("CreateFileW(inputLogPath.c_str(), GENERIC_WRITE", helper_session)
        self.assertIn("FlushFileBuffers(inputDiagnostics.get())", helper_session)
        self.assertIn("inputDiagnosticFailure()", helper_session)
        # The ConPTY child must not receive the helper's redirected stdio pipes, or input bypasses the pump.
        pseudoconsole_child = helper_session.split("PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE", 1)[1].split("} else {", 1)[0]
        self.assertIn("startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;", pseudoconsole_child)
        for stream in ("hStdInput", "hStdOutput", "hStdError"):
            self.assertIn("startup.StartupInfo." + stream + " = nullptr;", pseudoconsole_child)
        self.assertNotIn("GetStdHandle", pseudoconsole_child)

    def test_main_window_startup_crash_is_guarded_and_smoke_tested(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        update = main.split("void CMainDlg::UpdateButtons() {", 1)[1].split("\n}\n", 1)[0]
        open_ssh_label = update.split("GetDlgItem(IDC_OPEN_SSH)->SetWindowTextW(", 1)[1].split(";", 1)[0]
        # No connection is active at startup, so the fallback label must not dereference activeProfile.
        self.assertIn('L"Open SSH"', open_ssh_label)
        self.assertNotIn(': activeProfile->', " ".join(open_ssh_label.split()))
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        self.assertIn("python -u desktop/windows/tests/gui_startup_smoke.py desktop/windows/build/Release/TELIPHONES.exe --local-dumps",
                      workflow)
        smoke_step = workflow.split("gui_startup_smoke.py", 1)[1].split("- name:", 1)[0]
        self.assertIn("if ($LASTEXITCODE -ne 0) { throw", smoke_step)
        self.assertLess(workflow.index("gui_startup_smoke.py"), workflow.index("- name: Prepare application artifact"))
        self.assertIn("name: TELIPHONES-Windows-x64-symbols", workflow)
        self.assertIn("desktop/windows/build/Release/TELIPHONES.pdb", workflow)
        smoke = (ROOT / "tests/gui_startup_smoke.py").read_text(encoding="utf-8")
        for required in ("windows.ping(main)", "IsWindowEnabled(main)", "IDC_OPEN_SSH = 1010", "WM_CLOSE, 0, 0",
                         '"shutdown" not in names', "shutil.rmtree(dump_dir, ignore_errors=True)", "remove_local_dumps()",
                         "with IsolatedProfile([local, roaming]):", "complete_first_run(launch, startup_timeout, preferences_file)",
                         "wait_for_main_without_wizard(launch, startup_timeout)", "windows.click(wizard, IDOK)",
                         "the completed first-run wizard was shown again"):
            self.assertIn(required, smoke)
        self.assertIn("IDC_SETTINGS_VIEWPORT = 1325", smoke)
        self.assertIn("windows.control_text(viewport, IDC_APPS_HEADING)", smoke)
        # The smoke test must only press the wizard's own primary button; never the installer or setup actions.
        self.assertEqual(re.findall(r"windows\.click\(\w+, (\w+)\)", smoke), ["IDOK"])
        spec = importlib.util.spec_from_file_location("gui_startup_smoke", ROOT / "tests/gui_startup_smoke.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Wizard expectations must match the strings the application actually sets.
        settings = (ROOT / "src/app/AppSettingsDlg.cpp").read_text(encoding="utf-8")
        self.assertIn(f'SetWindowText(L"{module.WELCOME_TITLE}")', settings)
        headings = [heading for heading, _ in module.WIZARD_STEPS]
        actions = [action for _, action in module.WIZARD_STEPS]
        self.assertIn('L"{}" : step_ == 2 ? L"{}" : L"{}"'.format(*headings), settings)
        self.assertIn('L"{}" : step_ == 2 ? L"{}" : L"{}"'.format(*actions), settings)
        resource = (ROOT / "src/app/resource.h").read_text(encoding="utf-8")
        self.assertRegex(resource, rf"#define IDC_APPS_HEADING\s+{module.IDC_APPS_HEADING}\b")
        self.assertRegex(resource, rf"#define IDC_MESSAGE_TEXT\s+{module.IDC_MESSAGE_TEXT}\b")
        self.assertTrue(module.is_main_window_title("TELIPHONES 0.8.1"))
        self.assertFalse(module.is_main_window_title(module.WELCOME_TITLE))
        self.assertFalse(module.is_main_window_title("TELIPHONES Settings"))
        self.assertEqual(module.first_run_preferences(
            '{"schema":"x","browser":"default","terminal":"","locations":{},"setup":"completed","appearance":"system"}'),
            {"browser": "default", "terminal": "(none)"})
        for invalid in ('{"browser":"default","terminal":"","setup":"skipped"}', '{"browser":"","terminal":"","setup":"completed"}',
                        "[]", "not json"):
            with self.assertRaises(module.SmokeFailure):
                module.first_run_preferences(invalid)
        with tempfile.TemporaryDirectory() as temporary:
            local, roaming = Path(temporary, "Local"), Path(temporary, "Roaming")
            (local / "TELIPHONES").mkdir(parents=True)
            (local / "TELIPHONES/preferences.json").write_text("original")
            roaming.mkdir()
            with patch("builtins.print"), module.IsolatedProfile([local, roaming]):
                self.assertFalse((local / "TELIPHONES").exists())
                (local / "TELIPHONES/Diagnostics").mkdir(parents=True)
                (roaming / "TELIPHONES").mkdir()
            self.assertEqual((local / "TELIPHONES/preferences.json").read_text(), "original")
            self.assertFalse((local / "TELIPHONES/Diagnostics").exists())
            self.assertFalse((roaming / "TELIPHONES").exists())
            self.assertFalse((local / ("TELIPHONES" + module.PROFILE_BACKUP_SUFFIX)).exists())
            # A leftover backup from an interrupted run is never overwritten.
            (local / ("TELIPHONES" + module.PROFILE_BACKUP_SUFFIX)).mkdir()
            with self.assertRaises(module.SmokeFailure):
                with module.IsolatedProfile([local, roaming]):
                    pass
            self.assertEqual((local / "TELIPHONES/preferences.json").read_text(), "original")
        self.assertEqual(module.describe_exit_code(-1073741819), "3221225477 (0xC0000005): access violation")
        self.assertTrue(module.is_crash_exit_code(0xC0000005))
        self.assertTrue(module.is_crash_exit_code(0xC0000409))
        self.assertFalse(module.is_crash_exit_code(0))
        self.assertFalse(module.is_crash_exit_code(2))
        before = {'{"version":1,"utc":"2026-11-04T22:00:00Z","elapsed_ms":0,"session":"application","attempt":"",'
                  '"event":"shutdown","severity":"info","detail":"old"}'}
        after = before | {
            '{"version":1,"utc":"2026-11-04T22:10:00Z","elapsed_ms":0,"session":"application","attempt":"",'
            '"event":"startup","severity":"info","detail":"x"}',
            '{"version":1,"utc":"2026-11-04T22:10:01Z","elapsed_ms":0,"session":"ws-1","attempt":"a",'
            '"event":"connect","severity":"info","detail":"x"}',
            "not json",
        }
        self.assertEqual(module.new_application_events(before, after), [("startup", "info")])

    def test_native_mfc_terminal_integration_regressions_are_covered(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        probe = main.split("struct ProbeResult {", 1)[1].split("};", 1)[0]
        self.assertIn("bool sourcesRequestPending = false;", probe)
        heartbeat = main.split("MaintainWorkstationSession(address, false, &pairing, ", 1)[1].split(
            "} catch (const std::exception& e)", 1
        )[0]
        self.assertIn("result->sourcesRequestPending = lease.sourcesRequestPending;", heartbeat)

        terminal = (ROOT / "src/app/SshTerminalDlg.cpp").read_text()
        self.assertIn("static_cast<VTermKey>(", terminal)
        self.assertIn("CFont* oldFont = dc.SelectObject(&font_);", terminal)
        self.assertIn("dc.SelectObject(oldFont);", terminal)

        terminal_header = (ROOT / "src/core/TerminalEmulator.h").read_text()
        self.assertIn('#pragma push_macro("small")', terminal_header)
        self.assertIn('#pragma pop_macro("small")', terminal_header)
        app_header = (ROOT / "src/app/Appearance.h").read_text()
        framework = (ROOT / "src/app/framework.h").read_text()
        self.assertIn('#include "framework.h"', app_header)
        self.assertIn("#include <afxwin.h>", framework)

        resources = (ROOT / "src/app/resource.h").read_text()
        self.assertIn("#define IDC_SESSION_LABEL            1031", resources)
        self.assertNotEqual(
            re.search(r"^#define IDC_SESSION_LABEL\s+(\d+)$", resources, re.MULTILINE).group(1),
            re.search(r"^#define IDC_LOCK_WORKSTATION\s+(\d+)$", resources, re.MULTILINE).group(1),
        )

        session = (ROOT / "src/platform/SshSession.cpp").read_text()
        authentication = session.split("bool IsAuthenticated() override {", 1)[1].split(
            "bool IsAlive() override {", 1
        )[0]
        self.assertIn("WaitForSingleObject(authenticationEvent.get(), 0)", authentication)
        self.assertIn("PermitLocalCommand yes", session)
        self.assertIn("/ssh-auth ", session)
        self.assertNotIn("ReportAuthenticationRead", session)
        native_host = (ROOT / "tests/ssh_native_host.cpp").read_text()
        self.assertLess(native_host.index("output.find('>')"), native_host.index("console->WriteInput(command)"))
        self.assertIn('const std::string command = "set /a 29*13\\r";', native_host)
        self.assertIn("hasCommandResult()", native_host)
        for stage in ("PARENT_PIPE_READ", "CONPTY_INPUT_WRITE"):
            self.assertIn('reportInputStage("' + stage + '"', session)

    def test_workstation_heartbeat_updates_are_outside_migration_path(self):
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("src/core/WorkstationHeartbeat.cpp", cmake)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        handler = main.split("LRESULT CMainDlg::OnProbeDone", 1)[1].split(
            "LRESULT CMainDlg::OnOperationDone", 1
        )[0]
        migration = handler.index("if (result->migration)")
        rejected_admission = handler.index(
            "if (result->sessionAdmissionRequired && !result->sessionAdmissionError.empty())"
        )
        successful_admission = handler.index(
            "if (result->sessionAdmissionRequired && result->sessionAdmissionError.empty())"
        )
        self.assertLess(migration, rejected_admission)
        self.assertLess(rejected_admission, successful_admission)
        for transition in (
            "ApplyWorkstationSshRevocation",
            "ApplyWorkstationSshRequestRejection",
            "ApplyWorkstationSshApproval",
        ):
            self.assertGreater(handler.index(transition), successful_admission)

    def test_windows_targets_register_heartbeat_and_vendor_only_legacy_c_runtime_suppression(self):
        core_tests = project("TeliphonesCoreTests.vcxproj")
        core_sources = {
            item.get("Include", "").replace("\\", "/")
            for item in core_tests.findall("ms:ItemGroup/ms:ClCompile", NS)
        }
        self.assertIn("src/core/WorkstationHeartbeat.cpp", core_sources)

        application = project("TELIPHONES.vcxproj")
        vendor_sources = {
            item.get("Include", "").replace("\\", "/"): item
            for item in application.findall("ms:ItemGroup/ms:ClCompile", NS)
            if item.get("Include", "").replace("\\", "/").startswith("third_party/libvterm/src/")
        }
        self.assertEqual(len(vendor_sources), 9)
        for source, item in vendor_sources.items():
            definitions = item.findtext("ms:PreprocessorDefinitions", default="", namespaces=NS)
            self.assertIn("_CRT_SECURE_NO_WARNINGS", definitions, source)
        for item in application.findall("ms:ItemGroup/ms:ClCompile", NS):
            include = item.get("Include", "").replace("\\", "/")
            if include.startswith("src/"):
                definitions = item.findtext("ms:PreprocessorDefinitions", default="", namespaces=NS)
                self.assertNotIn("_CRT_SECURE_NO_WARNINGS", definitions, include)

    def test_connect_protection_is_credential_driven_not_a_settings_flag(self):
        services = (ROOT / "src/platform/Services.cpp").read_text()
        loader = services.split("std::string LoadPrivateKey(", 1)[1].split("void SetConnectPassword", 1)[0]
        self.assertIn("OpenConnectKey(target, stored, password)", loader)
        self.assertNotIn("LoadPreferences", loader)
        self.assertNotIn("return stored", loader)
        mutation = services.split("void SetConnectPassword(", 1)[1].split("void DeletePrivateKey", 1)[0]
        self.assertLess(mutation.index("LoadPrivateKey(target, oldPassword)"), mutation.index("writeKeyCredential(target, stored)"))
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        connect = main.split("void CMainDlg::OnConnect()", 1)[1].split("void CMainDlg::StartDisconnect", 1)[0]
        self.assertIn("PrivateKeyNeedsPassword(credentialTarget)", connect)
        self.assertIn("LoadPrivateKey(credentialTarget, unlock.password)", connect)
        self.assertLess(connect.index("LoadPrivateKey("), connect.index("RenderTunnel("))
        crypto = (ROOT / "src/core/ConnectProtection.cpp").read_text()
        self.assertIn('EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr)', crypto)
        self.assertNotIn("PBKDF", crypto)
        self.assertIn("EVP_DecryptFinal_ex", crypto)

    def test_tunnel_disk_config_cannot_recover_the_enrolled_private_key(self):
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        install = wireguard.split("bool InstallTunnel(", 1)[1].split("void RemoveTunnel(", 1)[0]
        self.assertIn("RenderBootstrapTunnel(parsed)", install)
        self.assertNotIn("RenderTunnel(parsed)", install)
        self.assertIn("KeyPipe pipe(parsed.privateKey)", install)
        helper = wireguard.split("DWORD helperUp(", 1)[1].split("DWORD runElevated(", 1)[0]
        self.assertLess(helper.index("ValidateBootstrapTunnel(parsed)"), helper.index("WriteNewFile(configPath"))
        self.assertLess(helper.index("WaitForService(serviceName(command.tunnelName), true"), helper.index("activateKey("))
        self.assertIn("GetNamedPipeClientProcessId", wireguard)
        self.assertIn("client != GetProcessId(helper)", wireguard)
        self.assertIn("PIPE_REJECT_REMOTE_CLIENTS", wireguard)
        self.assertIn("FILE_FLAG_FIRST_PIPE_INSTANCE", wireguard)
        self.assertNotIn("private_key=", wireguard)
        manage = (ROOT / "src/app/ConnectPasswordDlg.cpp").read_text().split("bool ManageConnectPassword", 1)[1]
        self.assertLess(manage.index("RemoveTunnel("), manage.index("SetConnectPassword("))

    def test_tunnel_startup_uses_scm_then_official_wireguard_nt_not_text_uapi(self):
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        startup = (ROOT / "src/platform/TunnelStartup.h").read_text()
        helper = wireguard.split("DWORD helperUp(", 1)[1].split("DWORD runElevated(", 1)[0]
        self.assertIn("status.state == SERVICE_STOPPED && !StartServiceW", helper)
        self.assertIn("WaitForService(serviceName(command.tunnelName), false, budget::kServiceRegisteredMs)", helper)
        self.assertIn("WaitForService(serviceName(command.tunnelName), true, budget::kServiceRunningMs)", helper)
        self.assertIn("QueryServiceStatusEx", startup)
        self.assertIn("SERVICE_STOP_PENDING", startup)
        self.assertIn("now >= deadline", startup)
        self.assertNotIn("OpenControlPipe", startup + wireguard)
        self.assertNotIn("ProtectedPrefix", wireguard)
        self.assertNotIn("Another VPN or a conflicting address", wireguard)
        self.assertIn("wireguard_nt::Api api(wireguard_nt::PrepareLibrary())", helper)
        self.assertIn("Stage::DependencyFailed", helper)
        self.assertIn("Stage::AdapterFailed", helper)
        self.assertIn("Stage::KeyFailed", helper)
        self.assertNotIn("handshake", helper.lower())
        native = (ROOT / "tests/tunnel_startup_native_tests.cpp").read_text()
        for symbol in ("CreateServiceW", "StartServiceW", "SERVICE_START_PENDING",
                       "delayedStartup", "stoppedService", "boundedStartup", "stoppingService",
                       "stuckStartPending", "helperLockExclusion"):
            self.assertIn(symbol, native)
        self.assertNotIn("CreateNamedPipeW", native)
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("add_test(NAME tunnel_startup_native COMMAND tunnel_startup_native_tests)", cmake)
        self.assertIn("TIMEOUT 60", cmake)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn("ctest --test-dir desktop/windows/build/ssh-native", workflow)

    def test_tunnel_lifecycle_preserves_failures_and_removes_only_owned_stuck_services(self):
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        startup = (ROOT / "src/platform/TunnelStartup.h").read_text()
        helper = wireguard.split("DWORD helperUp(", 1)[1].split("DWORD runElevated(", 1)[0]
        removal = wireguard.split("lifecycle::HelperResult removeOwnedTunnel(", 1)[1].split("DWORD helperUp(", 1)[0]
        # One mechanism: the official service is installed and removed by wireguard.exe; WireGuardNT only
        # updates the key on the adapter that service already owns.
        self.assertEqual(wireguard.count('"/installtunnelservice"'), 1)
        self.assertNotIn("WireGuardCreateAdapter", wireguard)
        # Overlapping helpers for one tunnel are excluded machine-wide before any state changes.
        self.assertLess(helper.index("HelperLock lock("), helper.index("removeOwnedTunnel("))
        self.assertLess(helper.index("lock.owned()"), helper.index('"/installtunnelservice"'))
        self.assertIn("Stage::ResidualTunnel", helper)
        # The helper owns one cancellation handle for its full lifetime, so a signalled event survives bounded UI exit.
        self.assertIn("Handle cancellation(OpenEventW", helper)
        self.assertIn("WaitForSingleObject(cancellation.get(), 0)", helper)
        self.assertNotIn("cancellationRequested", wireguard)
        # Cleanup outcome is reported with, not instead of, the original stage and Windows error.
        self.assertNotIn("return kHelperRemoveFailed", wireguard)
        self.assertIn("result.stage = stage;", helper)
        self.assertIn("result.error = error;", helper)
        # Forced termination only after SCM binary path and process image prove ownership.
        self.assertIn("IsOwnedTunnelServiceCommand(", removal)
        self.assertIn("SameWindowsPath(Narrow(image), expectedExe)", removal)
        self.assertLess(removal.index('"/uninstalltunnelservice"'), removal.index("TerminateOwnedServiceProcess("))
        self.assertLess(startup.index("if (!owned("), startup.index("TerminateProcess(process"))
        self.assertLess(startup.index("after.dwProcessId != before.dwProcessId"), startup.index("TerminateProcess(process"))
        self.assertIn("awaitAdapterRelease(tunnelName)", removal)
        # The caller never abandons a running helper or starts competing cleanup.
        run = wireguard.split("DWORD runElevated(", 1)[1].split("TunnelState QueryTunnel(", 1)[0]
        wait = run.split("budget::kHelperWaitMs", 1)[1].split("return exitCode;", 1)[0]
        self.assertNotIn("TerminateProcess", wait)
        install = wireguard.split("bool InstallTunnel(", 1)[1].split("void RemoveTunnel(", 1)[0]
        self.assertLess(install.index("catch (const HelperStillRunning&)"), install.index("RemoveTunnel(tunnelName)"))
        remove = wireguard.split("lifecycle::HelperResult removeOwnedTunnel(", 1)[1].split("DWORD helperUp(", 1)[0]
        self.assertIn("if (!tunnel_startup::Absent(status) && status.processId != 0)", remove)
        self.assertIn("HasOwnedServiceConfig", remove)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        shutdown = main.split("void CMainDlg::OnCancel()", 1)[1]
        self.assertIn("shutdown_with_recovery_state", shutdown)
        self.assertIn("closeDeadlineTickMs_", shutdown)
        completed = main.split("LRESULT CMainDlg::OnOperationDone", 1)[1].split("void CMainDlg::OnCancel()", 1)[0]
        self.assertIn("ConnectionStage::Disconnecting", completed)
        self.assertIn("The active operation was cancelled by Disconnect.", completed)
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("src/core/TunnelLifecycle.cpp", cmake)
        for name in ("TELIPHONES.vcxproj", "TeliphonesCoreTests.vcxproj"):
            sources = {
                item.get("Include", "").replace("\\", "/")
                for item in project(name).findall("ms:ItemGroup/ms:ClCompile", NS)
            }
            self.assertIn("src/core/TunnelLifecycle.cpp", sources, name)

    def test_disconnect_releases_adapter_and_reconnect_ignores_only_non_present_rows(self):
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        presence = wireguard.split("lifecycle::AdapterPresence TunnelAdapterPresence(", 1)[1].split("bool IsHelperInvocation(", 1)[0]
        # Interface status decides, and a failed enumeration is never treated as a released adapter.
        self.assertIn("OperStatus", presence)
        self.assertIn("ClassifyTunnelAdapter(false", presence)
        self.assertNotIn("return false", presence)
        self.assertIn("IfOperStatusNotPresent) == lifecycle::kInterfaceOperStatusNotPresent", wireguard)
        # Normal disconnect verifies adapter release instead of leaving the next connection to discover it.
        remove = wireguard.split("lifecycle::HelperResult removeOwnedTunnel(", 1)[1].split("DWORD helperUp(", 1)[0]
        self.assertLess(remove.index("removeVerifiedAdapter(tunnelName)"), remove.index("awaitAdapterRelease(tunnelName)"))
        self.assertIn("DeleteFileW(configPath.c_str())", remove)
        self.assertIn("runElevated", wireguard.split("void RemoveTunnel(", 1)[1].split("lifecycle::AdapterPresence TunnelAdapterPresence(", 1)[0])
        # The fixed release budget is unchanged; the fix is classification, not a longer wait.
        lifecycle = (ROOT / "src/core/TunnelLifecycle.h").read_text()
        self.assertIn("kAdapterReleaseMs = 5000", lifecycle)
        native = (ROOT / "tests/wireguard_nt_native_tests.cpp").read_text()
        integration = native.split("void integrationTests()", 1)[1]
        reconnect = integration.split("tunnel.remove();", 1)[1].split("HiddenDependency negativeControl;", 1)[0]
        self.assertIn("installFixture(tunnel", reconnect)
        self.assertIn("AdapterPresence::Active", reconnect)
        self.assertIn("tunnel.remove();", reconnect)
        self.assertIn("AdapterPresence::Absent", native.split("void remove()", 1)[1].split("std::wstring configPath()", 1)[0])

    def test_disconnect_serialises_removal_and_rechecks_service_after_adapter_wait(self):
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        remove = wireguard.split("void RemoveTunnel(", 1)[1].split("lifecycle::AdapterPresence TunnelAdapterPresence(", 1)[0]
        self.assertLess(remove.index("HelperLockName("), remove.index("runElevated("))
        self.assertLess(remove.index("lock->owned()"), remove.index("runElevated("))
        self.assertLess(remove.index("lock.reset()"), remove.index("runElevated("))
        helper_removal = wireguard.split("lifecycle::HelperResult removeOwnedTunnel(", 1)[1].split("DWORD helperUp(", 1)[0]
        self.assertIn("tunnel_startup::ReadStatus(service)", helper_removal)
        self.assertIn("tunnel_startup::AwaitAbsent(service, budget::kDeletionWaitMs)", helper_removal)
        elevated = wireguard.split("lifecycle::HelperResult removeOwnedTunnel(", 1)[1].split("DWORD helperUp(", 1)[0]
        # Request identity-verified PnP removal before waiting for the
        # asynchronous device lifecycle, and retain its native failure code.
        self.assertLess(elevated.index("removeVerifiedAdapter(tunnelName)"), elevated.index("awaitAdapterRelease(tunnelName)"))
        self.assertIn("CM_MapCrToWin32Err", wireguard)
        self.assertIn("Residual::AdapterRemovalFailed", elevated)
        final = elevated.split("finalAdapter = awaitAdapterRelease(tunnelName);", 1)[1]
        self.assertIn("ReadStatus(service)", final)
        self.assertIn("tunnel_startup::Absent(status)", final)
        self.assertIn("if (!outcome.cleanupIncomplete)", final)
        self.assertIn("DeleteFileW(record.c_str())", final)
        self.assertIn("CM_Locate_DevNodeW", wireguard)
        self.assertIn("CM_Query_And_Remove_SubTreeW", wireguard)
        self.assertIn("CM_LOCATE_DEVNODE_PHANTOM", wireguard)
        self.assertIn("CM_LOCATE_DEVNODE_PHANTOM", wireguard)
        self.assertIn('"tunnel_adapter_removal"', wireguard)
        self.assertIn('", CONFIGRET="', wireguard)
        self.assertIn('", veto_type="', wireguard)
        self.assertIn('", interface_readback="', wireguard)
        self.assertIn('", pnp_readback="', wireguard)
        self.assertIn('", service_readback="', wireguard)
        self.assertIn("MayClearOwnershipRecord(true, tunnel_startup::Absent(status)", wireguard)
        lifecycle = (ROOT / "src/core/TunnelLifecycle.cpp").read_text()
        self.assertIn("ReconcileAdapterPresence", lifecycle)
        self.assertIn("MayClearOwnershipRecord", lifecycle)
        self.assertIn("interfacePresence == AdapterPresence::Absent", lifecycle)
        self.assertIn("pnpObservationKnown && !pnpPresent", lifecycle)
        self.assertIn("Residual::AdapterRemovalIdentityMismatch", lifecycle)
        residual = wireguard.split("std::vector<std::string> ResidualTeliphonesTunnels(", 1)[1].split("bool IsHelperInvocation(", 1)[0]
        self.assertIn("readOwnership(name)", residual)
        self.assertIn("TunnelAdapterPresence(name)", residual)

    def test_startup_notices_are_visible_and_second_launch_activates_existing_window(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        show_error = main.split("void ShowError(const std::string& text) {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("!main->IsWindowVisible()", show_error)
        self.assertIn("PostMessage(WM_APP_STARTUP_NOTICES)", show_error)
        notices = main.split("LRESULT CMainDlg::OnStartupNotices(WPARAM, LPARAM) {", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(notices.index("ShowWindow(SW_SHOWNORMAL)"), notices.index("tlp::ui::ShowMessage"))
        self.assertIn("ON_MESSAGE(WM_APP_STARTUP_NOTICES, &CMainDlg::OnStartupNotices)", main)
        app = (ROOT / "src/app/TeliphonesApp.cpp").read_text()
        self.assertIn("ActivateExistingInstance();", app.split("ERROR_ALREADY_EXISTS", 1)[1].split("return FALSE;", 1)[0])
        self.assertIn("QueryFullProcessImageNameW", app)
        self.assertIn("SetForegroundWindow", app)
        self.assertIn("has no open window", app)
        for terminate in ("TerminateProcess", "PROCESS_TERMINATE"):
            self.assertNotIn(terminate, app)

    def test_admission_failure_is_classified_by_handshake_and_keeps_health_telemetry(self):
        services = (ROOT / "src/platform/Services.cpp").read_text()
        request = services.split("WorkstationSessionStatus MaintainWorkstationSession(", 1)[1].split("WinHttpQueryHeaders", 1)[0]
        self.assertIn("transportFailure(AdmissionStage::Reach)", request)
        self.assertIn("transportFailure(AdmissionStage::Response)", request)
        self.assertIn("WinHttpSetTimeouts(session.value, 3000, 3000, 5000, 5000)", request)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn("catch (const tlp::AdmissionTransportError& e)", main)
        self.assertIn("if (collectTelemetry || transportFailure)", main)
        self.assertIn("tlp::DescribeAdmissionFailure(", main)
        done = main.split("LRESULT CMainDlg::OnProbeDone(", 1)[1].split("LRESULT CMainDlg::OnOperationDone(", 1)[0]
        failure = done.split("if (result->sessionAdmissionRequired && !result->sessionAdmissionError.empty()) {", 1)[1]
        failure = failure.split("return 0;", 1)[0]
        self.assertLess(failure.index("recordHealth();"), failure.index('"Admission unavailable"'))
        self.assertIn('LogEvent("admission_failed"', failure)
        self.assertIn('LogEvent("admission_recovered"', done)
        self.assertEqual(done.count("active_->health->AddSample(result->sample);"), 1)
        diagnostics = (ROOT / "src/core/SessionDiagnostics.cpp").read_text()
        self.assertIn('"admission_failed", "admission_recovered"', diagnostics)
        # Recovery stays on the existing monitor tick; no extra retry loop or longer timeout is introduced.
        self.assertNotIn("Sleep(", (ROOT / "src/core/Admission.h").read_text())

    def test_every_logged_event_is_accepted_by_session_diagnostics(self):
        # An unlisted event is rejected by the store and its evidence is lost behind a single generic error.
        diagnostics = (ROOT / "src/core/SessionDiagnostics.cpp").read_text()
        allowed = diagnostics.split("bool eventValid(", 1)[1].split("};", 1)[0]
        accepted = set(re.findall(r'"([a-z_]+)"', allowed))
        logged = set()
        for source in [*(ROOT / "src/app").glob("*.cpp"), *(ROOT / "src/platform").glob("*.cpp")]:
            text = source.read_text()
            logged.update(re.findall(r'LogEvent\(\s*"([a-z_]+)"', text))
            logged.update(re.findall(r'WriteSessionEvent\([^;]*?"[^"]*",\s*"([a-z_]+)",\s*"(?:info|warning|error)"', text, re.S))
        self.assertGreater(len(logged), 20)
        self.assertEqual(sorted(logged - accepted), [])

    def test_reconnect_evidence_routes_and_residue_are_read_only_and_correlated(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        wireguard = (ROOT / "src/platform/WireGuard.cpp").read_text()
        services = (ROOT / "src/platform/Services.cpp").read_text()
        # The route check and network watch only read Windows state; no route or interface is ever modified.
        for mutation in ("CreateIpForwardEntry2", "DeleteIpForwardEntry2", "SetIpInterfaceEntry", "SetIfEntry"):
            self.assertNotIn(mutation, wireguard + services + main)
        route = wireguard.split("AddressRoute RouteToAddress(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("GetBestInterfaceEx", route)
        residue = wireguard.split("std::vector<std::string> ResidualTeliphonesTunnels(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("readOwnership(name)", residue)
        self.assertIn("installedSavedTunnels", residue)
        self.assertNotIn("RemoveTunnel", residue)
        stale = main.split("void CMainDlg::RemoveStaleTunnels() {", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(stale.index("ResidualTeliphonesTunnels(saved)"), stale.index("ShowMessage("))
        self.assertIn("Other WireGuard tunnels are not changed.", stale)
        recovery = main.split("void CMainDlg::OnRecover()", 1)[1].split("void CMainDlg::OnSelectionChanged", 1)[0]
        self.assertIn("ResidualTeliphonesTunnels(savedTunnels)", recovery)
        self.assertIn("RecoveryActionEnabled(recoveryState_, busy_)", recovery)
        self.assertIn('IDC_RECOVER', main)
        self.assertIn("Use Recover to retry", main)
        self.assertNotIn("Use Recover TELIPHONES to retry", main)
        self.assertIn("Choose Recover when ready", main)
        self.assertNotIn("Choose Recover TELIPHONES", main)
        self.assertIn('" Use Recover to retry;', main)
        self.assertIn('" Use Recover to retry.', main)
        self.assertIn("to retry.", main)
        self.assertIn('"recovery_reconcile"', main)
        self.assertIn("RecoveryActionEnabled(recoveryState_, busy_)", recovery)
        # Network changes are recorded and offered as context; they do not start another reconnect loop.
        changed = main.split("LRESULT CMainDlg::OnNetworkChanged(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('LogEvent("network_changed"', changed)
        for action in ("StartDisconnect", "OnConnect", "RunInBackground", "SetTimer"):
            self.assertNotIn(action, changed)
        self.assertIn('wcsncmp(alias, L"TELIPHONES-", 11) == 0', services)
        shutdown = main.split("KillTimer(kMonitorTimer);", 2)[-1]
        self.assertIn("StopWatchingNetworkChanges(networkWatch_)", shutdown)
        # The heartbeat carries the attempt id so PBX diagnostics can be matched to this attempt.
        self.assertIn('MaintainWorkstationSession(address, false, &pairing, "", "", "", attemptId)', main)
        self.assertIn("X-Teliphones-Attempt: ", services)
        probe = main.split("if (transportFailure) {", 1)[1].split("result->admissionTransportFailure = true;", 1)[0]
        self.assertIn("tlp::win::RouteToAddress(tunnelName, address)", probe)
        self.assertIn("context.correlationId = diagnosticId;", probe)

    def test_manual_recovery_reuses_owned_cleanup_and_resets_app_state(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        recovery = main.split("void CMainDlg::OnRecover()", 1)[1].split("void CMainDlg::OnSelectionChanged", 1)[0]
        self.assertIn("RecoveryActionEnabled(recoveryState_, busy_)", recovery)
        self.assertIn("++generation_", recovery)
        self.assertIn("RecoverSecureBrowserSessions()", recovery)
        self.assertIn("CloseAllManagedSsh()", recovery)
        self.assertIn("CleanAllSshRuntimes()", recovery)
        self.assertIn("RemoveTunnel(name)", recovery)
        self.assertIn("ResidualTeliphonesTunnels(savedTunnels)", recovery)
        self.assertIn("OperationKind::Recovery", recovery)
        done = main.split("LRESULT CMainDlg::OnOperationDone", 1)[1].split("void CMainDlg::OnCancel()", 1)[0]
        self.assertIn("case OperationKind::Recovery", done)
        self.assertIn("active_.reset()", done)
        self.assertNotIn("ShellExecuteW", done)
        self.assertIn('SetState("Not connected"', done)
        app = (ROOT / "src/app/TeliphonesApp.cpp").read_text()
        self.assertIn("WaitForSingleObject(previous, 30000)", app)
        self.assertIn("kInstanceMutex", app)
        self.assertNotIn("TerminateProcess", app)
        ssh = (ROOT / "src/platform/Ssh.cpp").read_text()
        self.assertIn("CleanAllSshRuntimes()", ssh)
        self.assertIn("IsProfileId(profileId)", ssh)
        self.assertNotIn("remove_all", ssh)
        apps = (ROOT / "src/platform/Applications.cpp").read_text()
        self.assertIn("RecoverSecureBrowserSessions()", apps)
        self.assertIn("removeOwnedSecureProfileDirectory(profilePath)", apps)
        self.assertIn("FILE_ATTRIBUTE_REPARSE_POINT", apps)
        native = (ROOT / "tests/wireguard_nt_native_tests.cpp").read_text()
        self.assertIn("void recoveryRegressionTests()", native)
        self.assertIn('arguments[0] == "--recovery"', native)

    def test_recovery_button_uses_centered_native_warning_icon(self):
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        self.assertIn('"Recover", IDC_RECOVER, 513, 388, 95, 18, BS_OWNERDRAW', resource)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        draw = main.split("void CMainDlg::OnDrawItem", 1)[1].split("void CMainDlg::OnInlineHistoryChanged", 1)[0]
        self.assertIn("LoadImageW(nullptr, IDI_WARNING, IMAGE_ICON, iconSize, iconSize, LR_SHARED)", draw)
        self.assertIn("GetDpiForWindow(m_hWnd)", draw)
        self.assertIn("totalWidth", draw)
        self.assertIn("const int labelWidth = static_cast<int>(labelSize.cx);", draw)
        self.assertIn("labelWidth + (iconWidth ? gap + iconWidth : 0)", draw)
        self.assertIn("left + labelWidth + gap", draw)
        self.assertIn("left + (item->rcItem.right - item->rcItem.left - totalWidth) / 2", draw)
        self.assertIn("DrawFocusRect", draw)
        self.assertNotIn("⚠", resource)

    def test_recovery_button_text_extent_and_layout_use_native_types(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        draw = main.split("void CMainDlg::OnDrawItem", 1)[1].split("if (controlId != IDC_HEALTH_INLINE_GRAPH", 1)[0]
        self.assertIn("dc.GetTextExtent(label.GetString(), label.GetLength())", draw)
        self.assertIn("const int labelWidth = static_cast<int>(labelSize.cx);", draw)
        self.assertIn("const int labelHeight = static_cast<int>(labelSize.cy);", draw)
        self.assertIn("std::max(labelHeight, iconSize)", draw)
        self.assertIn("const int top = static_cast<int>(item->rcItem.top", draw)

    def test_recovery_worker_uses_owned_saved_tunnel_snapshot(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        recovery = main.split("void CMainDlg::OnRecover()", 1)[1].split("void CMainDlg::OnSelectionChanged", 1)[0]
        worker = recovery.split("RunInBackground(m_hWnd, OperationKind::Recovery", 1)[1]
        capture = worker.split("(OperationResult& result)", 1)[0]
        body = worker.split("(OperationResult& result)", 1)[1]
        self.assertIn("[toProcess, recoveringActive, activeProfile, activeAddress, savedTunnels]", capture)
        self.assertNotIn("this", capture)
        self.assertIn("ResidualTeliphonesTunnels(savedTunnels)", body)
        self.assertNotIn("profiles_", body)

    def test_pair_dialog_mfc_handlers_and_geometry_types_are_native_compatible(self):
        header = (ROOT / "src/app/PairDlg.h").read_text()
        source = (ROOT / "src/app/PairDlg.cpp").read_text()
        self.assertIn("afx_msg BOOL OnMouseWheel(UINT flags, short delta, CPoint point);", header)
        self.assertNotIn("OnMouseWheel(UINT flags, short delta, CPoint point) override", header)
        self.assertIn("ON_WM_MOUSEWHEEL()", source)
        self.assertIn("static_cast<int>(rect.bottom)", source)
        self.assertIn("static_cast<int>(rect.bottom)", source)
        self.assertIn("static_cast<int>(std::min(window.Width(), work.Width()))", source)
        self.assertIn("static_cast<int>(std::min(window.Height(), work.Height()))", source)
        self.assertIn("static_cast<int>(std::clamp(window.left, work.left, work.right - width))", source)
        self.assertIn("static_cast<int>(std::clamp(window.top, work.top, work.bottom - height))", source)

    def test_ssh_runtime_cleanup_uses_canonical_diagnostic_redaction(self):
        ssh = (ROOT / "src/platform/Ssh.cpp").read_text()
        diagnostics = (ROOT / "src/core/SessionDiagnostics.h").read_text()
        self.assertIn('#include "../core/SessionDiagnostics.h"', ssh)
        self.assertIn("std::string SanitizeDiagnosticDetail(const std::string& detail);", diagnostics)
        self.assertIn("SanitizeDiagnosticDetail(error.what())", ssh)

    def test_ssh_runtime_cleanup_cannot_block_startup_and_exit_tears_down_everything(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        startup = main.split("profiles_ = tlp::win::LoadProfiles();", 1)[1].split("RefreshList();", 1)
        # Loading is its own step; per-profile cleanup runs afterwards and cannot report a load failure.
        self.assertNotIn("RemoveSshRuntime", startup[0])
        self.assertIn("tlp::CleanSshRuntimes(profiles_", startup[1].split("void ", 1)[0])
        # Every file an attempt writes is known to both the writer and the cleanup; nothing is deleted recursively.
        ssh = (ROOT / "src/platform/Ssh.cpp").read_text()
        session = (ROOT / "src/platform/SshSession.cpp").read_text()
        self.assertIn('"ssh.log"', (ROOT / "src/core/SshRuntime.h").read_text())
        self.assertIn("RemoveSshRuntimeTree(fs,", ssh)
        self.assertIn("FILE_ATTRIBUTE_REPARSE_POINT", ssh)
        self.assertIn("kSshRuntimeFiles", session)
        self.assertNotIn("remove_all", ssh)
        self.assertNotIn("legacy", ssh.lower())
        self.assertIn("SshRuntimeResidual", ssh)
        # Disconnect succeeds once the tunnel is removed and leftovers are reported, not fatal.
        self.assertIn("catch (const tlp::SshRuntimeResidual& residual)", main)
        exit_path = main.split("void CMainDlg::OnCancel()", 1)[1].split("CDialogEx::OnCancel();", 1)[0]
        self.assertIn("active_->cancellation->Cancel()", exit_path)
        self.assertIn('StartDisconnect("Application shutdown requested.")', exit_path)
        self.assertIn("GetTickCount64() + 5000", exit_path)
        self.assertIn("FinishClose()", exit_path)
        self.assertIn("void CloseAllManagedSsh()", session)
        # The managed Console is started only from the authorized Open SSH action,
        # and remains independent of application shutdown.
        self.assertIn("StartManagedSshConsole(profile)", main)
        self.assertIn("CSshTerminalDlg", main)
        terminal = (ROOT / "src/app/SshTerminalDlg.cpp").read_text()
        init = terminal.split("BOOL CSshTerminalDlg::OnInitDialog()", 1)[1].split("BOOL CSshTerminalDlg::InitializeConsole()", 1)[0]
        self.assertIn("return InitializeConsole();", init)
        self.assertIn("EndDialog(IDABORT);", init)
        stop = terminal.split("void CSshTerminalDlg::StopConsole()", 1)[1].split("void CSshTerminalDlg::OnDisconnect()", 1)[0]
        self.assertIn("catch (const std::exception& error)", stop)
        self.assertIn("try {\n            RecalculateGrid(width, height);", terminal)
        native = (ROOT / "tests/ssh_native_check.py").read_text()
        self.assertIn("def test_production_console_crash_leaves_no_session_and_next_start_recovers_runtime", native)
        self.assertIn('"--recover-runtime"', native)
        self.assertIn('"--recover-runtime"', (ROOT / "tests/ssh_native_host.cpp").read_text())
        self.assertIn("def pin_processes(pids):", native)
        self.assertIn("GetProcessTimes", native)
        self.assertIn("QueryFullProcessImageNameW", native)
        self.assertIn("def surviving_owned_processes(processes):", native)
        self.assertIn("def assert_owned_process_tree(root_pid, root_handle, processes):", native)
        self.assertIn("predates its captured parent instance", native)
        crash = native.split("def crash_and_recover(", 1)[1].split("def fixture_preflight", 1)[0]
        self.assertIn("pinned = pin_processes(owned)", crash)
        self.assertIn('WaitForSingleObject(item["handle"], 0)', crash)
        self.assertIn("surviving_owned_processes(pinned)", crash)
        self.assertNotIn("process_in_snapshot(pid) for pid in owned", crash)

    def test_wireguard_nt_dependency_and_private_only_update_are_pinned(self):
        manifest = json.loads((ROOT / "wireguard-nt.json").read_text())
        self.assertEqual(manifest["version"], "1.1")
        self.assertEqual(manifest["url"], "https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip")
        self.assertEqual(manifest["sha256"], "dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace")
        header = (ROOT / "src/platform/WireGuardNt.h").read_text()
        implementation = (ROOT / "src/platform/WireGuardNt.cpp").read_text()
        self.assertIn(manifest["files"]["bin/amd64/wireguard.dll"], header)
        self.assertIn("#include <wireguard.h>", header)
        self.assertIn("sizeof(WIREGUARD_INTERFACE) == 80", header)
        self.assertIn("SecureZeroMemory(&value, sizeof(value))", header)
        self.assertIn("value.Flags = WIREGUARD_INTERFACE_HAS_PRIVATE_KEY", implementation)
        self.assertNotIn("WIREGUARD_INTERFACE_REPLACE_PEERS", implementation)
        self.assertNotIn("WireGuardCreateAdapter", implementation)
        self.assertIn("CryptStringToBinaryA", implementation)
        self.assertNotIn("Base64Decode", implementation)
        self.assertIn("GENERIC_READ, FILE_SHARE_READ", implementation)
        self.assertIn("FILE_FLAG_OPEN_REPARSE_POINT", implementation)
        self.assertIn("LOAD_LIBRARY_SEARCH_SYSTEM32", implementation)
        for export in ("WireGuardOpenAdapter", "WireGuardCloseAdapter", "WireGuardSetConfiguration"):
            self.assertIn('"' + export + '"', implementation)
        self.assertIn("closeAdapter(adapter)", implementation)
        restore = (ROOT / "restore-wireguard-nt.ps1").read_text()
        for contract in ("AllowAutoRedirect = $false", "[Security.Cryptography.SHA256]::Create()", "$manifest.sha256",
                         "WireGuardNT extracted input SHA-256 mismatch", "$CheckOnly"):
            self.assertIn(contract, restore)
        self.assertNotIn("Get-FileHash", restore)
        self.assertIn("ComputeHash($stream)", restore)
        self.assertIn("finally { $stream.Dispose() }", restore)
        self.assertIn("finally { $algorithm.Dispose() }", restore)
        self.assertEqual(restore.count("(Get-Sha256 -Path "), 2)
        props = (ROOT / "WireGuardNT.props").read_text()
        self.assertIn("-CheckOnly", props)
        self.assertIn("WireGuardNT-LICENSE.txt", props)
        self.assertIn('Import Project="WireGuardNT.props"', (ROOT / "TELIPHONES.vcxproj").read_text())
        native = (ROOT / "tests/wireguard_nt_native_tests.cpp").read_text()
        for contract in ("InstallTunnel(", "before.peer()", "LastHandshake == 0", "HiddenDependency",
                         "~PrivateKeyUpdate()", "ERROR_ACCESS_DENIED", "ERROR_INVALID_PARAMETER",
                         "QueryTunnel(tunnel.name) == TunnelState::Running", "IsBootstrapTunnel(stored)"):
            self.assertIn(contract, native)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn("& $exe --integration", workflow)
        self.assertIn("steps.wireguard_fixture.outcome == 'success'", workflow)
        self.assertIn("wireGuardNtSha256", workflow)
        self.assertIn("build/artifact/wireguard.dll", workflow)
        self.assertIn("build/artifact/WireGuardNT-LICENSE.txt", workflow)

    @unittest.skipUnless(os.name == "nt", "Requires actual Windows PowerShell 5.1; no runtime downloaded")
    def test_wireguard_nt_restore_verifies_hashes_without_hash_cmdlet(self):
        executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        self.assertTrue(executable.is_file(), "Windows PowerShell must exist for native restore regression")
        with tempfile.TemporaryDirectory(prefix="wireguard nt [hash] ") as temporary:
            root = Path(temporary)
            script = root / "restore-wireguard-nt.ps1"
            shutil.copyfile(ROOT / script.name, script)
            archive = root / "fixture [archive].zip"
            inputs = {
                "bin/amd64/wireguard.dll": b"local fixture DLL bytes\x00\xff",
                "include/wireguard.h": b"local fixture header\r\n",
                "LICENSE.txt": b"",
            }
            with zipfile.ZipFile(archive, "w") as package:
                for name, data in inputs.items():
                    package.writestr("wireguard-nt/" + name, data)
            manifest = {
                "url": "https://invalid.invalid/no-network-permitted",
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "files": {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()},
            }
            manifest_path = root / "wireguard-nt.json"
            destination = root / "dependencies/wireguard-nt"
            quoted_script = str(script).replace("'", "''")
            quoted_archive = str(archive).replace("'", "''")
            for restricted in (False, True):
                with self.subTest(hash_cmdlet_unavailable=restricted):
                    bootstrap = "$ErrorActionPreference = 'Stop'; "
                    if restricted:
                        bootstrap += r"""
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1')
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1')
$env:PSModulePath = ''
$PSModuleAutoLoadingPreference = 'None'
function Get-FileHash { throw 'Regression: verifier must not depend on Get-FileHash' }
"""

                    def run(arguments, accepted, message=None):
                        result = subprocess.run(
                            [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                             bootstrap + f"& '{quoted_script}' {arguments}"],
                            capture_output=True, text=True, timeout=30, errors="replace")
                        output = result.stdout + result.stderr
                        self.assertEqual(result.returncode == 0, accepted, output)
                        if message:
                            self.assertIn(message, output)

                    if destination.exists():
                        shutil.rmtree(destination)
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    run("-CheckOnly", False, "inputs missing or modified")
                    self.assertFalse(destination.exists())
                    run(f"-ArchivePath '{quoted_archive}'", True)
                    for name, data in inputs.items():
                        self.assertEqual((destination / name).read_bytes(), data)
                    run("-CheckOnly", True)
                    dll = destination / "bin/amd64/wireguard.dll"
                    dll.write_bytes(b"modified")
                    run("-CheckOnly", False, "inputs missing or modified")
                    dll.unlink()
                    run("-CheckOnly", False, "inputs missing or modified")
                    run(f"-ArchivePath '{quoted_archive}'", True)
                    shutil.rmtree(destination)
                    bad_archive = dict(manifest, sha256="0" * 64)
                    manifest_path.write_text(json.dumps(bad_archive), encoding="utf-8")
                    run(f"-ArchivePath '{quoted_archive}'", False, "archive SHA-256 mismatch")
                    self.assertFalse(destination.exists(), "Archive mismatch must fail before extraction")
                    bad_input = copy.deepcopy(manifest)
                    bad_input["files"]["LICENSE.txt"] = "0" * 64
                    manifest_path.write_text(json.dumps(bad_input), encoding="utf-8")
                    run(f"-ArchivePath '{quoted_archive}'", False, "extracted input SHA-256 mismatch")
                    run("-CheckOnly", False, "inputs missing or modified")
                    shutil.rmtree(destination)
                    archive.unlink()
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    run(f"-ArchivePath '{quoted_archive}'", False)
                    self.assertFalse(destination.exists())
                    with zipfile.ZipFile(archive, "w") as package:
                        for name, data in inputs.items():
                            package.writestr("wireguard-nt/" + name, data)
                    manifest["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("ssh"),
                         "Local OpenSSH required; no download attempted")
    def test_fingerprint_diagnostics_with_real_openssh(self):
        spec = importlib.util.spec_from_file_location("fixture_real_fingerprint", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            identity, certificate, config = root / "identity.pub", root / "certificate.pub", root / "config"
            subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", str(root / "identity")],
                           capture_output=True, check=True, timeout=30)
            config.write_text("Host *\nBatchMode yes\nPasswordAuthentication no\n", encoding="ascii")
            certificate.write_text("deliberately invalid certificate\n", encoding="ascii")
            with patch.object(module, "KEYGEN", Path(shutil.which("ssh-keygen"))), \
                    patch.object(module, "SSH", Path(shutil.which("ssh"))), patch("builtins.print") as output:
                module.client_identity_diagnostics(config, identity, certificate, True)
                self.assertIn("Expected fingerprint rejection", output.call_args_list[-1].args[0])
                with self.assertRaises(module.NativeCommandError) as failure:
                    module.client_identity_diagnostics(config, identity, certificate)
                self.assertIn(failure.exception.returncode, (1, 255))

    def test_fingerprint_diagnostics_only_tolerate_designated_certificate_rejection(self):
        spec = importlib.util.spec_from_file_location("fixture_fingerprint", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            identity, certificate = root / "identity.pub", root / "certificate.pub"
            identity.write_text("public identity")
            certificate.write_text("deliberately invalid")
            rejected = module.NativeCommandError("fingerprint rejected (exit 1)", 1)
            with patch.object(module, "run", side_effect=["identityfile certificate.pub\n", "fingerprint", rejected]) as run, \
                    patch("builtins.print") as output:
                module.client_identity_diagnostics(root / "config", identity, certificate, True)
                self.assertEqual(run.call_args_list[-1].args[0], [module.KEYGEN, "-l", "-f", certificate])
                self.assertIn("Expected fingerprint rejection", output.call_args_list[-1].args[0])
            with patch.object(module, "run", side_effect=["", "fingerprint", "certificate fingerprint"]), \
                    patch("builtins.print"):
                module.client_identity_diagnostics(root / "config", identity, certificate, True)
            with patch.object(module, "run", side_effect=["", "fingerprint", module.NativeCommandError("invalid format", 255)]), \
                    patch("builtins.print"):
                module.client_identity_diagnostics(root / "config", identity, certificate, True)
            for deliberate, responses in (
                (False, ["", "fingerprint", rejected]),
                (True, ["", rejected]),
                (True, [rejected]),
                (True, ["", "fingerprint", module.NativeCommandError("unexpected exit", 2)]),
                (True, ["", "fingerprint", RuntimeError("launch failed")]),
                (True, ["", "fingerprint", TimeoutError("timed out")]),
            ):
                with self.subTest(deliberate=deliberate, responses=responses), \
                        patch.object(module, "run", side_effect=responses), patch("builtins.print"), \
                        self.assertRaises((RuntimeError, TimeoutError)):
                    module.client_identity_diagnostics(root / "config", identity, certificate, deliberate)
            certificate.unlink()
            with patch.object(module, "run", side_effect=["", "fingerprint"]), patch("builtins.print"), \
                    self.assertRaisesRegex(RuntimeError, "fingerprint input is not a file"):
                module.client_identity_diagnostics(root / "config", identity, certificate, True)

    def test_tampered_certificate_requires_rejection_and_destroyed_key_before_launch(self):
        fixture = (ROOT / "tests/ssh_native_check.py").read_text()
        host = (ROOT / "tests/ssh_native_host.cpp").read_text()
        self.assertIn("deliberately_invalid_certificate=tamper", fixture)
        method = fixture.split("    def test_expired_cert_and_wrong_host_fail_without_password_fallback", 1)[1]
        method = method.split("\n    def ", 1)[0]
        for required in ('self.assertIn("SSH certificate digital signature verification failed.", error)',
                         'self.assertIn("AUTHENTICATION_REJECTED_BEFORE_SSH", output)',
                         'self.assertIn("KEY_DESTROYED=1", output)',
                         'self.assertNotIn("SSH_PID=", output)', 'self.assertNotIn("PIPE_READY", output)',
                         'self.assertNotIn("TELIPHONES_LOGIN_OK", output', "WaitNamedPipeW(pipe, 100)",
                         "PasswordAuthentication no", "KbdInteractiveAuthentication no"):
            self.assertIn(required, method)
        rejection = host.split('const auto cert = params.at("certificate").asString();', 1)[1]
        rejection = rejection.split("tlp::win::SshAgent agent", 1)[0]
        self.assertIn("key->destroy()", rejection)
        self.assertIn("key->sign(tlp::Bytes{1})", rejection)
        self.assertIn("key->publicKey()", rejection)
        self.assertIn("if (!signingRejected || !publicKeyRejected)", rejection)
        self.assertIn("throw;", rejection)

    def test_native_certificate_selection_and_authenticated_crash_preconditions(self):
        session = (ROOT / "src/platform/SshSession.cpp").read_text()
        fixture = (ROOT / "tests/ssh_native_check.py").read_text()
        host = (ROOT / "tests/ssh_native_host.cpp").read_text()
        self.assertIn('IdentityFile " + quoted(state->directory + L"\\\\certificate.pub")', session)
        self.assertIn(r'\nCertificateFile none', session)
        self.assertIn("IdentityFile {quoted(root / 'certificate.pub')}", fixture)
        self.assertIn(r'CertificateFile none\nUserKnownHostsFile', fixture)
        for source in (session, fixture):
            self.assertIn("PubkeyAcceptedKeyTypes ssh-ed25519-cert-v01@openssh.com", source)
        for name in ("test_controller_crash_kills_owned_ssh_only", "test_ssh_crash_ends_agent_and_prevents_reuse"):
            method = fixture.split("    def " + name, 1)[1].split("\n    def ", 1)[0]
            self.assertIn('self.assertEqual(line(', method)
            self.assertIn('"TELIPHONES_SESSION_READY"', method)
        self.assertIn('self.assertIn("KEY_DESTROYED=1", output, output + error)', fixture)
        self.assertIn('program, "-n", "-vvv", "-E"', host)
        self.assertIn('action != "crash"', host)
        self.assertNotIn("Sleep(2000)", host)
        self.assertIn("TELIPHONES_SSH_TEST_LOG", session)
        self.assertIn("TELIPHONES_SSH_TEST_LOG", fixture)
        self.assertIn('glob("*-client.log")', fixture)
        self.assertIn("def pin_processes(pids):", fixture)
        crash = fixture.split("def crash_and_recover(", 1)[1].split("def fixture_preflight", 1)[0]
        self.assertIn("pinned = pin_processes(owned)", crash)
        self.assertIn('WaitForSingleObject(item["handle"], 0)', crash)
        self.assertNotIn("process_in_snapshot(pid) for pid in owned", crash)

    def test_system_process_inventory_never_opens_process_handles(self):
        spec = importlib.util.spec_from_file_location("fixture_inventory", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        kernel = MagicMock()
        kernel.CreateToolhelp32Snapshot.return_value = 456

        def first(_snapshot, entry):
            entry._obj.th32ProcessID = 123
            return True

        kernel.Process32FirstW.side_effect = first
        kernel.Process32NextW.return_value = False
        with patch.object(module, "kernel32", return_value=kernel), \
                patch.object(module.ctypes, "get_last_error", return_value=18, create=True):
            self.assertTrue(module.process_in_snapshot(123))
            self.assertFalse(module.process_in_snapshot(999))
        kernel.OpenProcess.assert_not_called()
        self.assertEqual(kernel.CloseHandle.call_count, 2)
        kernel.CreateToolhelp32Snapshot.assert_called_with(0x2, 0)
        with patch.object(module, "kernel32", return_value=kernel), \
                patch.object(module.ctypes, "get_last_error", return_value=5, create=True), \
                patch.object(module.ctypes, "WinError", return_value=PermissionError("access denied"), create=True), \
                self.assertRaises(PermissionError):
            module.process_in_snapshot(999)
        kernel.CreateToolhelp32Snapshot.return_value = module.ctypes.c_void_p(-1).value
        with patch.object(module, "kernel32", return_value=kernel), \
                patch.object(module.ctypes, "get_last_error", return_value=5, create=True), \
                patch.object(module.ctypes, "WinError", return_value=PermissionError("snapshot denied"), create=True), \
                self.assertRaisesRegex(PermissionError, "snapshot denied"):
            module.process_in_snapshot(123)

    def test_fixture_identification_exchange_and_bounded_startup(self):
        spec = importlib.util.spec_from_file_location("fixture_readiness", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        banner = b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n"
        connection = MagicMock()
        connection.recv.side_effect = [bytes([byte]) for byte in banner]
        self.assertEqual(module.exchange_ssh_identification(connection), banner)
        connection.sendall.assert_called_once_with(b"SSH-2.0-TELIPHONES_fixture_probe\r\n")
        methods = [call[0] for call in connection.method_calls]
        self.assertLess(methods.index("sendall"), methods.index("recv"))
        for error in (TimeoutError("no server banner"), ConnectionResetError(10054, "reset"), None):
            connection = MagicMock()
            connection.recv.side_effect = error
            connection.recv.return_value = b""
            with self.subTest(error=error), self.assertRaisesRegex(RuntimeError, "connected failures are not retried"):
                module.exchange_ssh_identification(connection)
        for banner in (b"HTTP/1.1 200 OK\r\n", b"SSH-2.0-\r\n", b"x" * 255):
            connection = MagicMock()
            connection.recv.side_effect = [bytes([byte]) for byte in banner]
            with self.subTest(banner=banner), self.assertRaisesRegex(RuntimeError, "expected complete SSH-2.0"):
                module.exchange_ssh_identification(connection)
        with tempfile.TemporaryDirectory() as root:
            pid = Path(root) / "pid"
            pid.write_text("123", encoding="ascii")
            with patch.object(module.time, "monotonic", side_effect=[0, 16]), \
                    patch.object(module.socket, "create_connection") as connect, \
                    self.assertRaisesRegex(RuntimeError, "actual attempts=0"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_not_called()
            with patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module.time, "sleep"), patch.object(module.time, "monotonic", return_value=0), \
                    patch.object(module.socket, "create_connection", side_effect=ConnectionRefusedError("not bound")) as connect, \
                    self.assertRaisesRegex(RuntimeError, "actual attempts=10"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            self.assertEqual(connect.call_count, 10)
            with patch.object(module, "process_in_snapshot", return_value=False), \
                    patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module.socket, "create_connection") as connect, \
                    self.assertRaisesRegex(RuntimeError, "PID 123 absent"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_not_called()
            connection = MagicMock()
            connection.__enter__.return_value = connection
            with patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module, "alive", side_effect=PermissionError("SYSTEM OpenProcess denied")) as alive, \
                    patch.object(module.time, "sleep"), patch.object(module.socket, "create_connection",
                        side_effect=[ConnectionRefusedError("not bound"), connection]) as connect, \
                    patch.object(module, "exchange_ssh_identification", return_value=b"SSH-2.0-test\r\n"), \
                    patch("builtins.print"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            self.assertEqual(connect.call_count, 2)
            alive.assert_not_called()
            with patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module.socket, "create_connection", return_value=connection) as connect, \
                    patch.object(module, "exchange_ssh_identification", side_effect=RuntimeError("identification reset")), \
                    self.assertRaisesRegex(RuntimeError, "identification reset"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_called_once()
            with patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module.socket, "create_connection", side_effect=PermissionError("access denied")) as connect, \
                    self.assertRaisesRegex(RuntimeError, "TCP connect failed on attempt 1"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_called_once()
            for state in (None, 0, 1, 3):
                with self.subTest(state=state), patch.object(module, "fixture_task_state", return_value=state), \
                        patch.object(module.socket, "create_connection") as connect, \
                        self.assertRaisesRegex(RuntimeError, "expected controlled SYSTEM task running"):
                    module.wait_fixture_listener(22001, pid, "fixture-task")
                connect.assert_not_called()
            with patch.object(module, "fixture_task_state", side_effect=[4, 3]), \
                    patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module.socket, "create_connection", return_value=connection), \
                    patch.object(module, "exchange_ssh_identification", return_value=b"SSH-2.0-test\r\n"), \
                    self.assertRaisesRegex(RuntimeError, "owned task/server stopped"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            with patch.object(module, "fixture_task_state", side_effect=[2, 4, 4]), \
                    patch.object(module, "process_in_snapshot", return_value=True), \
                    patch.object(module.time, "sleep") as sleep, \
                    patch.object(module.socket, "create_connection", return_value=connection) as connect, \
                    patch.object(module, "exchange_ssh_identification", return_value=b"SSH-2.0-test\r\n"), \
                    patch("builtins.print"):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_called_once()
            sleep.assert_called_once_with(0.25)
            with patch.object(module, "fixture_task_state", return_value=4), \
                    patch.object(module, "process_in_snapshot", side_effect=PermissionError("snapshot denied")), \
                    patch.object(module.socket, "create_connection") as connect, \
                    self.assertRaises(PermissionError):
                module.wait_fixture_listener(22001, pid, "fixture-task")
            connect.assert_not_called()
            cls = module.WindowsSshTests
            cls.root, cls.server_pid, cls.stop_file = Path(root), pid, Path(root) / "stop"
            cls.task, cls.port, cls.server_requested = "fixture-task", 22001, True
            Path(str(pid) + ".stopped").write_text("Job process count: 0\n", encoding="ascii")
            probe = MagicMock()
            probe.__enter__.return_value = probe
            probe.connect_ex.return_value = 10061
            with patch.object(module, "process_in_snapshot", return_value=False), \
                    patch.object(module, "alive", side_effect=PermissionError("OpenProcess denied")) as alive, \
                    patch.object(module, "fixture_task_state", return_value=None), \
                    patch.object(module, "run") as run, patch.object(module.socket, "socket", return_value=probe), \
                    patch("builtins.print"):
                cls.stop_server()
            alive.assert_not_called()
            run.assert_called_once_with(["schtasks.exe", "/Delete", "/TN", "fixture-task", "/F"])
            log = Path(root) / "server.log"
            log.write_bytes(b"old verbose log\n" * 2000 + b"actual startup failure\n")
            tail = module.server_log_tail(log)
            self.assertLessEqual(len(tail.encode()), 8192)
            self.assertLessEqual(len(tail.splitlines()), 30)
            self.assertTrue(tail.endswith("actual startup failure"))

    @patch("builtins.print")
    def test_fixture_acl_operations_and_descriptor_verification(self, _print):
        spec = importlib.util.spec_from_file_location("fixture_acl", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        sids = ["S-1-5-18", "S-1-5-32-544"]
        descriptor = {"owner": sids[0], "protected": True, "rules": [
            {"sid": sid, "allow": True, "inherited": False, "mask": 0x1F01FF,
             "inheritance": 0, "propagation": 0, "unsupported_flags": 0} for sid in sids]}
        with patch.object(module, "run") as run, patch.object(module, "security_state", return_value=descriptor):
            module.secure_path("D:/fixture/host", sids[0], sids)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(commands, [
                [module.HOST, "--security", "RestrictFile", "D:/fixture/host", "host"],
                ["icacls.exe", "D:/fixture/host", "/setowner", "*S-1-5-18"]])
        for field, value in (("owner", "S-1-1-0"), ("protected", False)):
            invalid = {**descriptor, field: value}
            with self.subTest(field=field), self.assertRaises(AssertionError):
                module.verify_security(invalid, sids[0], sids)
        for field, value in (("sid", "S-1-1-0"), ("mask", 0x120089), ("inherited", True),
                             ("allow", False), ("inheritance", 3), ("propagation", 1), ("unsupported_flags", 64)):
            invalid = copy.deepcopy(descriptor)
            invalid["rules"][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                module.verify_security(invalid, sids[0], sids)
        task = {**descriptor, "principal": "S-1-5-18", "logon_type": 5, "run_level": 1}
        module.verify_security(task, sids[0], sids, task=True)
        with self.assertRaises(AssertionError):
            module.verify_security({**task, "logon_type": 3}, sids[0], sids, task=True)
        runner_sid = "S-1-5-21-1-2-3-1001"
        baseline = copy.deepcopy(descriptor)
        baseline["owner"] = runner_sid
        baseline["rules"].append({**baseline["rules"][0], "sid": runner_sid})
        invalid = copy.deepcopy(baseline)
        invalid["rules"].append({**invalid["rules"][0], "sid": "S-1-1-0"})
        observations = [baseline, invalid, baseline]
        for field in ("extra", "owner", "protected", "mask", "deny"):
            observed = copy.deepcopy(invalid if field in ("extra", "deny") else baseline)
            if field == "owner":
                observed["owner"] = sids[1]
            elif field == "protected":
                observed["protected"] = False
            elif field == "mask":
                observed["rules"][0]["mask"] = 0x120089
            elif field == "deny":
                observed["rules"][-1]["allow"] = False
            observations.extend((observed, baseline))
        with tempfile.TemporaryDirectory() as root, patch.object(module, "run"), \
                patch.object(module, "security_state", side_effect=observations) as inspected:
            module.native_acl_regression(Path(root), runner_sid)
            self.assertEqual(inspected.call_count, 13)
            self.assertFalse((Path(root) / "acl-negative-probe").exists())
        with tempfile.TemporaryDirectory() as root, patch.object(module, "run"), \
                patch.object(module, "security_state", return_value=baseline), \
                self.assertRaisesRegex(RuntimeError, "requires an actual explicit Everyone ACE"):
            module.native_acl_regression(Path(root), runner_sid)
        with tempfile.TemporaryDirectory() as root, patch.object(module, "run"), \
                patch.object(module, "security_state", side_effect=[baseline, invalid, baseline, baseline]), \
                self.assertRaisesRegex(RuntimeError, "accepted actual invalid ACL"):
            module.native_acl_regression(Path(root), runner_sid)
        with patch.object(module, "run") as run, patch.object(module, "security_state", return_value=baseline):
            module.secure_path("D:/fixture/ca.pub", runner_sid, [*sids, runner_sid])
            self.assertEqual(run.call_args_list[0].args[0],
                             [module.HOST, "--security", "RestrictFile", "D:/fixture/ca.pub", "file"])
            directory = copy.deepcopy(baseline)
            for rule in directory["rules"]:
                rule["inheritance"] = 3
            with patch.object(module, "security_state", return_value=directory):
                module.secure_path("D:/fixture", runner_sid, [*sids, runner_sid], directory=True)
            self.assertEqual(run.call_args_list[2].args[0],
                             [module.HOST, "--security", "RestrictFile", "D:/fixture", "directory"])
        cls = module.WindowsSshTests
        with patch.object(module, "native_acl_regression"), patch("builtins.print"), \
                patch.object(cls, "root", Path("fixture"), create=True), patch.object(cls, "sid", sids[0], create=True), \
                patch.object(cls, "setUpClass") as setup, patch.object(cls, "doClassCleanups") as cleanup, \
                patch.object(cls, "tearDown_exceptions", [], create=True):
            module.fixture_preflight()
            setup.assert_called_once()
            cleanup.assert_called_once()
            with patch.object(cls, "setUpClass"), patch.object(cls, "doClassCleanups"), \
                    patch.object(cls, "tearDown_exceptions", [(RuntimeError, RuntimeError("cleanup failed"), None)], create=True), \
                    self.assertRaisesRegex(RuntimeError, "cleanup failed"):
                module.fixture_preflight()
            with tempfile.TemporaryDirectory() as parent:
                cls.root = Path(parent) / "owned-fixture"
                cls.root.mkdir()
                cls.task = "TELIPHONES-sshd-test-0123456789abcdef"
                with patch.object(module, "fixture_task_state", return_value=4), \
                        self.assertRaisesRegex(RuntimeError, "Preserving fixture directory"):
                    cls.remove_temporary()
                self.assertTrue(cls.root.is_dir())
                pid_file = cls.root / "server.pid"
                pid_file.write_text("123", encoding="ascii")
                with patch.object(module, "process_in_snapshot", side_effect=[True, False]) as alive, \
                        patch.object(module.time, "sleep") as sleep:
                    module.wait_server_exit(pid_file)
                    self.assertEqual(alive.call_count, 2)
                    sleep.assert_called_once_with(0.1)
                with patch.object(module, "fixture_task_state", return_value=None), \
                        patch.object(module, "process_in_snapshot", return_value=False):
                    cls.remove_temporary()
                self.assertFalse(cls.root.exists())
        with patch.object(cls, "setUpClass", side_effect=RuntimeError("setup operation failed")), \
                patch.object(cls, "doClassCleanups") as cleanup, \
                patch.object(cls, "tearDown_exceptions", [], create=True), \
                self.assertRaisesRegex(RuntimeError, "setup operation failed"):
            module.fixture_preflight()
        cleanup.assert_called_once()

    def test_native_security_has_no_powershell_module_dependency(self):
        fixture = (ROOT / "tests/ssh_native_check.py").read_text(encoding="utf-8")
        for dependency in ("powershell.exe", "Get-Acl", "Get-ScheduledTask", "PSModulePath"):
            self.assertNotIn(dependency, fixture)
        native = (ROOT / "tests/fixture_security.cpp").read_text(encoding="utf-8")
        for api in ("GetNamedSecurityInfoW", "GetSecurityDescriptorOwner", "GetSecurityDescriptorDacl",
                    "GetSecurityDescriptorControl", "GetAce", "GetSecurityDescriptor",
                    "SE_DACL_PROTECTED", "TASK_DONT_ADD_PRINCIPAL_ACE", "TokenElevation",
                    "GetVolumeInformationW", "FS_PERSISTENT_ACLS", "SetNamedSecurityInfoW",
                    "DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION"):
            self.assertIn(api, native)
        self.assertIn("HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)", native)
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn("tests/fixture_security.cpp", cmake)
        self.assertIn("oleaut32 taskschd", cmake)
        self.assertFalse((ROOT / "tests/fixture_security.ps1").exists())

    def test_native_fixture_signature_transport_preserves_exact_bytes(self):
        spec = importlib.util.spec_from_file_location("fixture_transport", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        message = "TELIPHONES-SSH-REQUEST-2\nworkstation\nchallenge\nsession\npublic-key\n"
        result = subprocess.CompletedProcess(["keygen"], 0, b"verified\r\n", b"")
        with patch.object(module.subprocess, "run", return_value=result) as process:
            self.assertEqual(module.run(["keygen"], input=message), "verified\r\n")
            self.assertEqual(process.call_args.kwargs["input"], message.encode("utf-8"))
            self.assertNotIn("text", process.call_args.kwargs)
            self.assertNotIn("encoding", process.call_args.kwargs)
        with patch.object(module, "run", return_value='{"owner":"S-1-5-18"}') as process:
            self.assertEqual(module.security_state("File", "D:/a b/key")["owner"], "S-1-5-18")
            self.assertEqual(process.call_args.args[0], [module.HOST, "--security", "File", "D:/a b/key"])

    def test_powershell_diagnostics_compare_isolated_discovery_environments(self):
        spec = importlib.util.spec_from_file_location("ps_environment", ROOT / "tests/powershell_environment_check.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for module_path_key in ("PSModulePath", "PSMODULEPATH", None):
            with self.subTest(module_path_key=module_path_key):
                environment = {"SystemRoot": "C:/Windows", "PATH": "C:/Windows/System32"}
                if module_path_key is not None:
                    environment.update({module_path_key: "C:/PowerShell7/Modules", "PSHOME": "C:/PowerShell7"})
                expected_parent = environment.copy()
                expected_isolated = {key: value for key, value in environment.items()
                                     if key.casefold() not in ("psmodulepath", "pshome")}
                results = [subprocess.CompletedProcess([], 1, "loader exception details", ""),
                           subprocess.CompletedProcess([], 0, "Microsoft.PowerShell.Security loaded", "")]
                # Windows os.environ.copy() uppercases keys; use an exact mapping,
                # not the host's case-normalising environment implementation.
                with patch.object(module.os, "environ", environment), patch.object(module.os, "name", "nt"), \
                        patch.object(module, "Path", PureWindowsPath), \
                        patch.object(module.subprocess, "run", side_effect=results) as process, \
                        patch("builtins.print") as output:
                    module.main()
                    self.assertEqual(process.call_count, 2)
                    first, second = process.call_args_list
                    self.assertEqual(first.kwargs["env"], expected_parent)
                    self.assertEqual(second.kwargs["env"], expected_isolated)
                    self.assertIsNot(first.kwargs["env"], environment)
                    self.assertIsNot(second.kwargs["env"], environment)
                    self.assertEqual(environment, expected_parent)
                    self.assertIn("System32\\WindowsPowerShell\\v1.0\\powershell.exe", first.args[0][0])
                    self.assertEqual(first.args[0], second.args[0])
                    self.assertIn("Microsoft.PowerShell.Utility", first.args[0][-1])
                    self.assertIn("Command = 'Get-FileHash'", first.args[0][-1])
                    self.assertTrue(any("loader exception details" in str(call) for call in output.call_args_list))

    def test_contract_stdout_rejects_windows_double_translation(self):
        spec = importlib.util.spec_from_file_location("portable_contract", ROOT / "tests/contract_check.py")
        module = importlib.util.module_from_spec(spec)
        importers = sys.meta_path[:]
        try:
            with patch.object(sys, "argv", ["contract_check.py", "contract_tool"]):
                spec.loader.exec_module(module)
        finally:
            sys.meta_path[:] = importers
        renderer = b"[Interface]\r\nAddress = 100.70.1.2/32\r\n\r\n[Peer]\r\n"
        windows_text_stdout = renderer.replace(b"\n", b"\r\n")
        for mode in ("administrator", "support"):
            for output, accepted in ((renderer, True), (windows_text_stdout, False),
                                     (renderer.replace(b"\r\n", b"\n"), False)):
                with self.subTest(mode=mode, output=output):
                    result = subprocess.CompletedProcess(["contract_tool", mode], 0, output, b"")
                    with patch.object(module.subprocess, "run", return_value=result) as process:
                        if accepted:
                            self.assertEqual(module.tool(mode).stdout, renderer.decode().replace("\r\n", "\n"))
                        else:
                            with self.assertRaisesRegex(AssertionError, "must preserve renderer CRLF bytes"):
                                module.tool(mode)
                        self.assertNotIn("text", process.call_args.kwargs)
        helper = (ROOT / "tests/contract_tool.cpp").read_text(encoding="utf-8")
        self.assertIn("_setmode(_fileno(stdout), _O_BINARY)", helper)

    def test_workflow_independent_suites_preserve_failures_and_diagnostics(self):
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        steps = {match.group(1): match.group(2) for match in
                 re.finditer(r"      - name: ([^\n]+)\n(.*?)(?=\n      - name: |\Z)", workflow, re.DOTALL)}
        ctest = steps["Run all portable CTests with complete diagnostics"]
        native = steps["Run native Windows OpenSSH integration independently"]
        tunnel = steps["Run native tunnel service startup tests independently"]
        self.assertIn("!cancelled() && steps.native_build.outcome == 'success'", tunnel)
        self.assertNotIn("steps.openssh", tunnel)
        self.assertIn("-R '^tunnel_startup_native$'", tunnel)
        self.assertIn("--no-tests=error", tunnel)
        self.assertIn("if ($LASTEXITCODE -ne 0) { throw", tunnel)
        for step in (ctest, native):
            self.assertIn("!cancelled()", step)
            self.assertIn("steps.native_build.outcome == 'success'", step)
            self.assertIn("steps.openssh.outcome == 'success'", step)
            self.assertIn("if ($LASTEXITCODE -ne 0) { throw", step)
            self.assertIn("Tee-Object", step)
        self.assertIn("steps.native_preflight.outcome == 'success'", native)
        self.assertIn("steps.fixture_preflight.outcome == 'success'", native)
        fixture = steps["Preflight actual isolated Windows SSH fixture"]
        self.assertIn("--fixture-preflight", fixture)
        self.assertIn("!cancelled()", fixture)
        self.assertNotIn("contract", fixture)
        self.assertNotIn("contract", native)
        self.assertNotIn("steps.native_preflight", ctest)
        self.assertIn("--verbose --output-on-failure --no-tests=error --output-junit", ctest)
        self.assertNotIn("continue-on-error", workflow)
        self.assertIn("if: always()", steps["Upload startup diagnostics on failure"])
        self.assertNotIn("if:", steps["Prepare application artifact"])
        for name in ("Run native Windows core and diagnostics regression tests",
                     "Run native pairing, appearance, layout and Connection Health window tests",
                     "Verify real x64 native executable and runtime dependencies",
                     "Smoke-test executable loading without UAC or networking"):
            self.assertIn("!cancelled() && steps.application_build.outcome == 'success'", steps[name])

    def test_native_task_definition_preserves_windows_paths(self):
        spec = importlib.util.spec_from_file_location("native_fixture", ROOT / "tests/ssh_native_check.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {"SystemRoot": "C:/Windows"}), patch.object(sys, "argv", ["fixture", "host.exe"]):
            spec.loader.exec_module(module)
        args = ["--fixture-server", "C:\\Windows\\System32\\OpenSSH\\sshd.exe",
                "D:\\test directory\\config", "D:\\test directory\\log", "stop", "pid"]
        xml = ET.fromstring(module.task_xml("D:\\test directory\\host.exe", args))
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertEqual(xml.findtext("t:Principals/t:Principal/t:UserId", namespaces=ns), "S-1-5-18")
        self.assertIsNone(xml.find("t:Principals/t:Principal/t:LogonType", ns))
        self.assertEqual(xml.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=ns), "HighestAvailable")
        self.assertEqual(xml.find("t:Principals/t:Principal", ns).get("id"), "System")
        self.assertEqual(xml.find("t:Actions", ns).get("Context"), "System")
        self.assertIsNone(xml.find("t:Triggers", ns))
        self.assertEqual(xml.get("version"), "1.2")
        self.assertEqual(xml.findtext("t:Actions/t:Exec/t:Command", namespaces=ns), "D:\\test directory\\host.exe")
        self.assertEqual(xml.findtext("t:Actions/t:Exec/t:Arguments", namespaces=ns), subprocess.list2cmdline(args))
        self.assertEqual(xml.findtext("t:Settings/t:ExecutionTimeLimit", namespaces=ns), "PT10M")
        self.assertEqual(xml.findtext("t:Settings/t:AllowStartOnDemand", namespaces=ns), "true")
        fixture = (ROOT / "tests/ssh_native_check.py").read_text(encoding="utf-8")
        self.assertIn('run(["schtasks.exe", "/Create", "/TN", cls.task, "/XML", xml, "/RU", "SYSTEM"])', fixture)
        self.assertLess(fixture.index('security_state("Task", cls.task, cls.sid)'),
                        fixture.index('run(["schtasks.exe", "/Run", "/TN", cls.task])'))
        self.assertEqual(len([name for name in dir(module.WindowsSshTests) if name.startswith("test_")]), 12)

    def test_ctest_platform_boundary_and_native_ssh_gate(self):
        stubbed = ("project", "set_target_properties", "set_tests_properties", "add_library", "add_executable",
                   "target_compile_options", "target_include_directories", "target_link_libraries",
                   "target_compile_definitions", "enable_testing", "add_custom_command",
                   "add_custom_target", "add_dependencies")
        script = "\n".join(f"macro({name})\nendmacro()" for name in stubbed)
        script += """
macro(find_package)
    if("${ARGV0}" STREQUAL "Python3")
        set(Python3_FOUND TRUE)
        set(Python3_EXECUTABLE python)
    endif()
endmacro()
function(add_test)
    message(STATUS "REGISTERED=${ARGV1}")
endfunction()
"""
        portable = {"connect_protection", "terminal_emulator", "core_tests", "session_diagnostics", "build_layout", "contract_check",
                    "managed_ssh_check", "ssh_crypto_check"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registration.cmake"
            for platform in ("Windows", "Linux"):
                path.write_text(script + f'\nset(CMAKE_SYSTEM_NAME {platform})\n'
                                f'set(WIN32 {"TRUE" if platform == "Windows" else "FALSE"})\n'
                                f'include("{(ROOT / "CMakeLists.txt").as_posix()}")\n', encoding="utf-8")
                result = subprocess.run(["cmake", "-P", str(path)], text=True,
                                        capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                registered = re.findall(r"REGISTERED=(\w+)", result.stdout)
                expected = portable | ({"broker_contract_check"} if platform == "Linux" else
                                       {"tunnel_startup_native", "wireguard_nt_unit"})
                self.assertEqual(set(registered), expected)
                self.assertEqual(len(registered), len(expected))
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        self.assertIn("-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON", workflow)
        self.assertIn("tests/provision_openssh.ps1", workflow)
        self.assertIn("third_party/libvterm/LICENSE", workflow)
        self.assertIn("build/artifact/libvterm-LICENSE.txt", workflow)
        self.assertLess(workflow.index("tests/provision_openssh.ps1"),
                        workflow.index("ctest --test-dir"))
        self.assertLess(workflow.index("tests/provision_openssh.ps1"),
                        workflow.index("Restore declared static OpenSSL"))
        self.assertLess(workflow.index("ssh_native_host.exe --preflight"),
                        workflow.index("ctest --test-dir"))
        self.assertIn("python desktop/windows/tests/ssh_native_check.py", workflow)
        self.assertIn("throw 'Native Windows named-pipe/OpenSSH integration failed.'", workflow)

    def test_native_ssh_provisioning_and_isolated_system_fixture(self):
        provision = (ROOT / "tests/provision_openssh.ps1").read_text(encoding="utf-8")
        for required in ("Get-WindowsCapability -Online", "Add-WindowsCapability -Online -Name $name",
                         "OpenSSH.Client~~~~0.0.1.0", "OpenSSH.Server~~~~0.0.1.0",
                         "$verified.State -ne 'Installed'", "$result.RestartNeeded",
                         "@('ssh.exe', 'ssh-keygen.exe', 'sshd.exe')", "$env:GITHUB_PATH",
                         "Get-FileHash", "$LASTEXITCODE", "$global:LASTEXITCODE = 0"):
            self.assertIn(required, provision)
        for forbidden in ("Start-Service", "Set-Service", "Invoke-WebRequest", "winget", "choco"):
            self.assertNotIn(forbidden, provision)
        native = (ROOT / "tests/ssh_native_check.py").read_text(encoding="utf-8")
        for required in ("disable_debug_privilege()", "SO_EXCLUSIVEADDRUSE", "StrictModes yes",
                         '"/RU", "SYSTEM"', '"S-1-5-18"', '"schtasks.exe", "/Create"',
                         '"schtasks.exe", "/Run"', '"schtasks.exe", "/Delete"', "cls.stop_file.touch()",
                         'KEYGEN, "-Y", "verify"', 'SSHD, "-T"', '"/setowner", "*" + owner',
                         "Unrelated-process agent probe did not complete within five seconds"):
            self.assertIn(required, native)
        host = (ROOT / "tests/ssh_native_host.cpp").read_text(encoding="utf-8")
        for required in ("WinLocalSystemSid", "CryptProtectData", "CryptUnprotectData",
                         "fixtureServer(argv)", "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
                         "accounting.ActiveProcesses == 0", "TerminateJobObject", 'L".stopped"'):
            self.assertIn(required, host)
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn("target_compile_definitions(teliphones_fixture_core PRIVATE TELIPHONES_SSH_LOOPBACK_FIXTURE)", cmake)
        self.assertNotIn("TELIPHONES_SSH_LOOPBACK_FIXTURE", (ROOT / "TELIPHONES.vcxproj").read_text())
        self.assertIn("ssh_native_host PRIVATE teliphones_fixture_crypto", cmake)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        self.assertIn("if: always() && env.STARTUP_DIAGNOSTICS != ''", workflow)
        self.assertIn("ssh_native_host.exe --cleanup-only", workflow)

    def test_windows_version_is_consistent_and_embedded(self):
        header = (ROOT / "src/app/Version.h").read_text()
        parts = []
        for component in ("MAJOR", "MINOR", "PATCH", "BUILD"):
            match = re.search(rf"^#define TELIPHONES_VERSION_{component}\s+(\d+)\s*$", header, re.MULTILINE)
            self.assertIsNotNone(match, component)
            value = int(match.group(1))
            self.assertTrue(0 <= value <= 65535, component)
            parts.append(value)
        base = ".".join(map(str, parts[:3]))
        product = base
        numeric = ".".join(map(str, parts))
        self.assertEqual(product, "0.10.0")
        self.assertEqual(numeric, "0.10.0.0")
        self.assertIn(f'"version-string": "{product}"', (ROOT / "vcpkg.json").read_text(encoding="utf-8"))
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"# TELIPHONES {product} for Windows", readme)
        self.assertIn(f"**{numeric}**", readme)
        self.assertIn("0.9.0.1", readme)
        self.assertIn("0.9.0.0", (ROOT.parents[1] / "README.md").read_text(encoding="utf-8"))
        # App-only targets deliberately leave the server repository product table unchanged.
        self.assertIn(f"## {product} — Unreleased", changelog)
        self.assertEqual(re.findall(r"^## (\d+\.\d+\.\d+) ", changelog, re.MULTILINE)[0], product)
        self.assertIn(f"**{numeric}**", changelog)
        self.assertIn("route-aware", readme)
        self.assertIn("release blocker", readme)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text(encoding="utf-8")
        self.assertIn("TELIPHONES-SSH.exe", workflow)
        broker_source = (ROOT.parents[1] / "teliphones/support_broker.py").read_text(encoding="utf-8")
        broker_version = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']\s*$', broker_source, re.MULTILINE)
        broker_protocol = re.search(r"^PROTOCOL\s*=\s*(\d+)\s*$", broker_source, re.MULTILINE)
        self.assertIsNotNone(broker_version)
        self.assertIsNotNone(broker_protocol)
        module_version = ET.parse(ROOT.parents[1] / "teliphones/module.xml").getroot().findtext("version")
        self.assertEqual(module_version, "0.9.0.1")
        self.assertRegex(module_version or "", r"^\d+\.\d+\.\d+(?:\.\d+)?$")
        self.assertEqual(broker_version.group(1), module_version)
        changelog_text = " ".join(changelog.split())
        self.assertRegex(
            changelog_text,
            rf"FreePBX module/root broker \*\*{re.escape(module_version)}\*\*, protocol "
            rf"\*\*{re.escape(broker_protocol.group(1))}\*\*",
        )
        registered = {
            item.attrib["Include"].replace("\\", "/")
            for item in project("TELIPHONES.vcxproj").findall("ms:ItemGroup/ms:ClInclude", NS)
        }
        self.assertIn("src/app/Version.h", registered)
        rc = (ROOT / "src/app/TELIPHONES.rc").read_text()
        self.assertIn('#include "Version.h"', rc)
        self.assertEqual(len(re.findall(r"^\s*VS_VERSION_INFO VERSIONINFO", rc, re.MULTILINE)), 1)
        for declaration in (
            "FILEVERSION TELIPHONES_VERSION_NUMERIC",
            "PRODUCTVERSION TELIPHONES_VERSION_NUMERIC",
            'VALUE "FileVersion", TELIPHONES_VERSION_FILE_STRING',
            'VALUE "ProductVersion", TELIPHONES_VERSION_STRING',
            'VALUE "OriginalFilename", "TELIPHONES.exe',
            "FILEFLAGS VS_FF_PRERELEASE",
            'VALUE "Translation", 0x0809, 1200',
        ):
            self.assertIn(declaration, rc)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn('#include "Version.h"', main)
        self.assertIn('SetWindowText(Widen("TELIPHONES " TELIPHONES_VERSION_STRING)', main)
        installer = (ROOT / "src/platform/WireGuardInstaller.cpp").read_text()
        self.assertIn('#include "../app/Version.h"', installer)
        self.assertIn('Widen("TELIPHONES/" TELIPHONES_VERSION_STRING)', installer)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn("$expectedProductVersion = $parts[0..2] -join '.'", workflow)
        for check in (
            "GetVersionInfo($exe)", "$version.IsPreRelease", "$version.FileVersion",
            "$version.ProductVersion", "$fixedFileVersion", "$fixedProductVersion",
            "build-info.json", "sourceRevision = $env:GITHUB_SHA", "runId = $env:GITHUB_RUN_ID",
            "Get-FileHash", "desktop/windows/build/artifact/CHANGELOG.md",
        ):
            self.assertIn(check, workflow)

    def test_product_disclaimers_and_licence_packaging(self):
        source = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        self.assertIn('"Saved connections", IDC_PBX_HEADING', resource)
        self.assertNotIn('"My PBXs & Remote Support"', resource)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn('#include "Version.h"', source)
        self.assertIn("ON_BN_CLICKED(IDC_APPS_ABOUT, &CAppSettingsDlg::OnAbout)", source)
        self.assertIn('"About...", IDC_APPS_ABOUT', resource)
        self.assertIn('"TELIPHONES " TELIPHONES_VERSION_STRING " for Windows is licensed under GPLv3.', source)
        self.assertIn("TELIPHONES is a UK registered trademark.", source)
        self.assertIn("does not grant trademark rights", source)
        layout = (ROOT / "src/app/DesktopLayout.cpp").read_text()
        self.assertIn("SetDlgItemText(IDC_PRODUCT_FOOTER", layout)
        self.assertIn('"TELIPHONES " TELIPHONES_VERSION_STRING " for Windows is licensed under GPLv3.', layout)
        self.assertIn("move(Find(IDC_PRODUCT_FOOTER), fixed.disclaimer)", layout)
        self.assertIn('SS_CENTER | SS_CENTERIMAGE | SS_ENDELLIPSIS', resource)
        self.assertNotIn('"TELIPHONES is a UK registered trademark.\\r\\n"', layout)
        self.assertIn("desktop/windows/build/artifact/LICENSE", workflow)
        module_version = ET.parse(ROOT.parents[1] / "teliphones/module.xml").getroot().findtext("version")
        self.assertRegex(module_version or "", r"^\d+\.\d+\.\d+(?:\.\d+)?$")
        for path, statement in ((ROOT / "README.md",
             r"TELIPHONES\s+0\.10\.0\s+for Windows[^.\n]*licensed under GPLv3"),):
            text = path.read_text(encoding="utf-8")
            self.assertRegex(text, statement)
            self.assertIn("TELIPHONES is a UK registered trademark.", text)
            self.assertIn("does not grant trademark rights", text)

    def test_application_compiles_every_native_source(self):
        app = project("TELIPHONES.vcxproj")
        compiled = {
            item.attrib["Include"].replace("\\", "/")
            for item in app.findall("ms:ItemGroup/ms:ClCompile", NS)
        }
        expected = {path.relative_to(ROOT).as_posix() for path in (ROOT / "src").rglob("*.cpp")}
        expected.update(path.relative_to(ROOT).as_posix()
                        for path in (ROOT / "third_party/libvterm/src").rglob("*.c"))
        helper_main = "src/platform/SshConsoleMain.cpp"
        self.assertEqual(compiled, expected - {helper_main})
        helper = project("SshConsole.vcxproj")
        self.assertIn(helper_main, {item.attrib["Include"].replace("\\", "/")
                                   for item in helper.findall("ms:ItemGroup/ms:ClCompile", NS)})
        self.assertIn("SshConsole.vcxproj", {item.attrib["Include"]
                                          for item in project("TELIPHONES.vcxproj").findall("ms:ItemGroup/ms:ProjectReference", NS)})
        project_headers = {
            item.attrib["Include"].replace("\\", "/")
            for item in app.findall("ms:ItemGroup/ms:ClInclude", NS)
        }
        self.assertIn("src/app/ConnectionHealthDlg.h", project_headers)
        self.assertIn("src/core/ConnectionHealth.h", project_headers)
        self.assertIn("src/app/ConnectionHealthDlg.cpp", compiled)
        self.assertIn("src/core/ConnectionHealth.cpp", compiled)

    def test_pairing_access_choice_is_web_first_and_ssh_opt_in(self):
        source = (ROOT / "src/app/PairDlg.cpp").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        self.assertIn("IDC_PAIR_ACCESS", source)
        self.assertIn('access->AddString(L"FreePBX Web Access")', source)
        self.assertIn('access->AddString(L"FreePBX Web + SSH Access")', source)
        self.assertIn("access->SetCurSel(0)", source)
        self.assertIn("tlp::CreatePairRequest(", source)
        self.assertIn("access->GetCurSel() == 1", source)
        self.assertIn("[this]() { return tlp::win::GenerateWorkstationSshIdentity(profile); }", source)
        self.assertNotIn("RequireEphemeralSshProvider", source)
        self.assertIn("pairing.ssh && sshPublicKey_.empty()", source)
        self.assertIn("if (sshKeyRequested_) {", source)
        self.assertIn("COMBOBOX        IDC_PAIR_ACCESS", resource)

    def test_pairing_dialogue_groups_order_keyboard_and_initial_availability(self):
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        dialog = resource.split("IDD_PAIR DIALOGEX", 1)[1].split("\nEND", 1)[0]
        self.assertIn('GROUPBOX        "Request access"', dialog)
        self.assertIn('GROUPBOX        "Complete pairing"', dialog)
        ids = ["IDC_PAIR_WORKSTATION", "IDC_PAIR_ACCESS", "IDC_PAIR_GENERATE", "IDC_PAIR_REQUEST",
               "IDC_PAIR_COPY", "IDC_PAIR_RESPONSE", "IDC_PAIR_SSHUSER", "IDOK"]
        positions = [dialog.index(identifier + ",") for identifier in ids]
        self.assertEqual(positions, sorted(positions), "Resource order is native keyboard tab order")
        previous_bottom = 0
        for identifier in ids:
            match = re.search(rf"{identifier},\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)([^\n]*)", dialog)
            self.assertIsNotNone(match, identifier)
            x, y, width, height = map(int, match.groups()[:4])
            self.assertGreaterEqual(y, previous_bottom)
            self.assertLessEqual(x + width, 470)
            if identifier == "IDC_PAIR_ACCESS":
                height = 18  # Resource height includes the expanded dropdown list, not its closed face.
            previous_bottom = y + height
            self.assertLessEqual(previous_bottom, 458)
            if identifier in ("IDC_PAIR_COPY", "IDC_PAIR_RESPONSE", "IDOK"):
                self.assertIn("WS_DISABLED", match.group(5))
        self.assertRegex(dialog, r'IDC_PAIR_SSHUSER,[^\n]*ES_READONLY[^\n]*NOT WS_VISIBLE')
        self.assertIn('IDC_PAIR_SSHLABEL', dialog)
        for mnemonic in ("&Workstation", "&Access", "&Generate", "&Copy", "&Paste", "&Save"):
            self.assertIn(mnemonic, dialog)
        self.assertIn('CAPTION "Add my PBX"', dialog)
        self.assertIn("SetWindowText(L\"Add my PBX\")", (ROOT / "src/app/PairDlg.cpp").read_text())
        self.assertIn("Connectivity > TELIPHONES > Pair a Workstation", dialog)

    def test_pair_dialog_responsive_layout_scales_edges_and_pins_footer(self):
        source = (ROOT / "src/app/PairDlg.cpp").read_text()
        layout = source.split("void CPairDlg::ArrangePairDialog()", 1)[1].split("void CPairDlg::OnSize", 1)[0]
        self.assertIn("const LONG baseWidth = std::max<LONG>(1, ScaleForDpi(initialClientWidth_));", layout)
        self.assertIn("const auto scaleX = [&](int x) { return MulDiv(x, client.Width(), baseWidth); };", layout)
        self.assertIn("const int right = scaleX(item.original.right);", layout)
        self.assertIn("bottom - top", layout)
        self.assertIn("client.bottom - ScaleForDpi(item.bottomGap + item.original.Height())", layout)
        self.assertIn("SetScrollInfo(SB_VERT, &info, TRUE)", layout)
        self.assertIn("ON_MESSAGE(WM_DPICHANGED, &CPairDlg::OnDpiChanged)", source)
        self.assertIn("ON_MESSAGE(WM_DPICHANGED_AFTERPARENT, &CPairDlg::OnDpiLayout)", source)
        self.assertIn("LONG CPairDlg::FooterTop(const CRect& client) const", source)
        self.assertIn("LONG CPairDlg::ScaledContentExtent() const", source)
        self.assertIn("LONG CPairDlg::ScaleForDpi(LONG value) const", source)
        dpi_handler = source.split("LRESULT CPairDlg::OnDpiChanged", 1)[1].split("LRESULT CPairDlg::OnDpiLayout", 1)[0]
        self.assertIn("MonitorFromRect(&suggested, MONITOR_DEFAULTTONEAREST)", dpi_handler)
        self.assertIn("monitor.rcWork", dpi_handler)
        self.assertIn("const int minimumGap = MulDiv(8, initialDpi_, 96);", source)
        native = (ROOT / "tests/pair_dialog_tests.cpp").read_text()
        self.assertIn("set(CMAKE_CXX_STANDARD 17)", (ROOT / "CMakeLists.txt").read_text())
        self.assertIn("return std::string{};", native)
        self.assertNotRegex(native, r"\breturn\s*\{\s*\}\s*;")
        self.assertIn("std::max<LONG>(0L, scrollInfo.nMax", native)
        self.assertIn("std::max<LONG>(\n        0L, currentScroll.nMax", native)
        for property_check in (
            "tab order after enabled Response must reach HTTPS hostname",
            "initial pairing content must start at scroll position 0",
            "initial HTTPS hostname region does not match viewport intersection",
            "initial HTTPS hostname effective visibility mismatch",
            "intermediate scroll must expose the expected hostname portion",
            "focused hostname is not fully visible after reveal"):
            self.assertIn(property_check, native)
        self.assertIn("tab sequence mismatch (disabled controls omitted)", native)
        self.assertIn("tab sequence mismatch after request generation", native)
        self.assertNotIn("rect.bottom <= client.bottom", native)
        for required in ("pairing control geometry: id=",
                  "Save starts visibly disabled until a valid pairing response is entered",
                 "expected visible-disabled Save and visible-interactive Cancel",
                 "monitorWorkArea=",
                 "simulated DPI dialogue remains inside the actual monitor work area",
                  "valid web pairing response enables Save",
                  "valid SSH pairing response enables Save",
                  "geometric overlap with footer id=",
                 "input hit-test failed for id=",
             'assertScrollGeometry("top", 0)',
             'assertScrollGeometry("intermediate", partialScroll)',
             'assertScrollGeometry("maximum", maxScroll)',
                 '") expectedVisible=("',
             "intermediate scroll position exercises clipped partial visibility",
             "keyboard focus reveal did not scroll to the off-screen hostname",
                 "Save and Cancel remain pinned to the resized client bottom",
                     "initial Save and Cancel remain visible in client coordinates",
                     "resized Save and Cancel remain visible in client coordinates",
                         'assertFooterVisible(stage, okBottomGap, cancelBottomGap)',
                 "DPI-scaled Save and Cancel remain visible in client coordinates",
                 "restored-DPI Save and Cancel remain visible in client coordinates",
                 "Cancel remains within the resized client bounds"):
            self.assertIn(required, native)
        self.assertIn("visibleRect.bottom > viewport.bottom", native)
        self.assertIn("rect.bottom <= viewport.top", native)
        self.assertIn("rect.top >= viewport.bottom", native)
        self.assertIn("GetComboBoxInfo", native)
        self.assertIn("::MapWindowPoints(source, destination", native)
        self.assertIn("const HWND source = control;", native)
        self.assertIn("rcItem is relative to the combo's client origin", native)
        self.assertIn("rawRcItem=", native)
        self.assertIn("mappedFace=", native)
        self.assertIn("actualControl=", native)
        settings_native = (ROOT / "tests/settings_dialog_tests.cpp").read_text()
        self.assertIn("::MapWindowPoints(source, destination", settings_native)
        self.assertIn("const HWND source = control;", settings_native)
        self.assertIn("rcItem is relative to the combo's client origin", settings_native)
        self.assertIn("rawRcItem=", settings_native)
        self.assertIn("checkSettingsFooterWithinClient(dialog, \"initial\")", settings_native)
        self.assertIn("checkSettingsFooterWithinClient(dialog, \"compact-resize\")", settings_native)
        self.assertIn("requiredBottomGap=", settings_native)
        self.assertIn("visibleRect.top < priorVisibleBottom", native)
        self.assertIn("rect.right <= resizedClient.right", native)

    def test_settings_dialog_has_responsive_scroll_and_pinned_actions(self):
        source = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        header = (ROOT / "src/app/AppSettingsDlg.h").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        dialog = resource.split("IDD_APP_SETTINGS DIALOGEX", 1)[1].split("\nEND", 1)[0]
        for contract in ("ON_WM_SIZE()", "ON_WM_VSCROLL()", "ON_WM_MOUSEWHEEL()",
                         "ON_MESSAGE(WM_DPICHANGED", "OnDpiLayout", "SetScrollInfo(SB_VERT", "OnGetMinMaxInfo"):
            self.assertIn(contract, source)
        for field in ("contentExtent_", "scrollOffset_", "layoutReady_", "initialClientHeight_"):
            self.assertIn(field, header)
        self.assertIn("FooterBottomGap", source)
        self.assertIn("std::max(minimumGap, originalGap)", source)
        self.assertIn("FooterTop(client)", source)
        init = source.split("BOOL CAppSettingsDlg::OnInitDialog()", 1)[1].split("void CAppSettingsDlg::Arrange()", 1)[0]
        self.assertIn("GetClientRect(&client);", init)
        self.assertNotIn("ModifyStyle", init)
        for control in ("IDC_APPS_SKIP", "IDC_APPS_ABOUT", "IDOK", "IDCANCEL"):
            self.assertIn(control, dialog)
        self.assertIn("WS_THICKFRAME", dialog.split("STYLE", 1)[1].split("\n", 1)[0])
        self.assertIn('IDC_SETTINGS_VIEWPORT, "STATIC", WS_CLIPCHILDREN | WS_VSCROLL', dialog)
        self.assertIn("SubclassWindow(viewportWindow)", source)
        self.assertNotIn("viewport_->ShowScrollBar", source)
        self.assertIn("bool IsLayoutVisible(HWND window)", source)
        self.assertIn("if (!IsLayoutVisible(item.window)", source)
        self.assertIn("void CSettingsViewport::OnVScroll", source)
        self.assertIn("UpdateScrollInfo();", source)
        self.assertIn("viewport_->GetClientRect(&viewportClient)", source)
        self.assertIn("viewport_->SetScrollInfo(SB_VERT", source)
        self.assertIn("IDC_APPS_BROWSER_LABEL || id == IDC_APPS_BROWSER", source)
        self.assertIn("initialViewportWidth_", header)
        self.assertIn("sectionFrames_", header)
        self.assertIn("if (owner_) owner_->OnVScroll(code, position, bar)", source)
        settings_native = (ROOT / "tests/settings_dialog_tests.cpp").read_text()
        self.assertIn("GetDlgItem(IDC_SETTINGS_VIEWPORT)", settings_native)
        self.assertIn("checkSettingsViewportGeometry", settings_native)
        self.assertIn("::GetParent(control->GetSafeHwnd()) != viewport->GetSafeHwnd()", settings_native)
        self.assertIn("!::IsWindowVisible(focus->GetSafeHwnd())", source)
        self.assertIn('GROUPBOX        "Connectivity - WireGuard for Windows"', dialog)
        self.assertIn("secure HTTPS management requires Edge, Chrome or Brave", source)

    def test_secure_https_browser_selection_is_explicit_and_no_fallback(self):
        source = (ROOT / "src/platform/Applications.cpp").read_text()
        core = (ROOT / "src/core/SecureBrowser.cpp").read_text()
        launchers = (ROOT / "src/core/Launchers.cpp").read_text()
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn('ResolveApp(AppKind::Browser, preferences.browser', source)
        self.assertNotIn('ResolveApp(AppKind::Browser, "edge"', source)
        self.assertIn('loweredName != "brave.exe"', core)
        self.assertIn('"--incognito"', core)
        self.assertIn("does not fall back to the Windows default browser", main)
        self.assertIn('add(programFiles, "\\\\BraveSoftware\\\\Brave-Browser\\\\Application\\\\brave.exe")', source)
        self.assertIn('id == "edge" || id == "chrome" || id == "brave"', launchers)
        self.assertIn("IsSupportedSecureBrowser(app.id)", launchers)
        self.assertIn("IsSupportedSecureBrowser(id)", launchers)
        settings = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        self.assertIn("IsSupportedSecureBrowser(app.id)", settings)

    def test_pairing_dialogue_invalidates_and_revalidates_without_trusting_account_edit(self):
        source = (ROOT / "src/app/PairDlg.cpp").read_text()
        for binding in ("ON_EN_CHANGE(IDC_PAIR_WORKSTATION, &CPairDlg::OnRequestChanged)",
                        "ON_CBN_SELCHANGE(IDC_PAIR_ACCESS, &CPairDlg::OnRequestChanged)",
                        "ON_EN_CHANGE(IDC_PAIR_RESPONSE, &CPairDlg::OnResponseChanged)"):
            self.assertIn(binding, source)
        self.assertIn("profile.workstationName = name", source)
        self.assertIn("profile.workstationName == ", source)
        self.assertIn("sshKeyRequested_ == (access->GetCurSel() == 1)", source)
        self.assertIn("if (!InvalidateRequest()) return", source)
        reset = source.split("bool CPairDlg::InvalidateRequest()", 1)[1].split("void CPairDlg::OnRequestChanged", 1)[0]
        for field in ("request_", "publicKey_", "sshPublicKey_", "nonce_"):
            self.assertIn(field + ".clear()", reset)
        self.assertIn("return DiscardKey()", reset)
        save = source.split("void CPairDlg::OnOK()", 1)[1].split("bool CPairDlg::DiscardKey()", 1)[0]
        self.assertIn("pairing = ValidatedResponse()", save)
        self.assertIn("std::string sshUser = pairing.sshUser", save)
        self.assertNotIn("GetEdit(this, IDC_PAIR_SSHUSER)", source)
        self.assertIn("if (sshKeyRequested_ && !pairing.ssh)", source)
        window_project = project("HealthWindowTests.vcxproj")
        compiled = {item.attrib["Include"].replace("\\", "/")
                    for item in window_project.findall("ms:ItemGroup/ms:ClCompile", NS)}
        self.assertIn("src/app/PairDlg.cpp", compiled)
        self.assertIn("tests/pair_dialog_tests.cpp", compiled)
        self.assertIn("RunPairDialogTests(this)", (ROOT / "tests/health_window_tests.cpp").read_text())
        native_tests = (ROOT / "tests/pair_dialog_tests.cpp").read_text()
        json_contract = (ROOT / "src/core/Json.cpp").read_text()
        self.assertIn("if (managed || version3)", native_tests)
        self.assertIn('value.emplace("ssh_user", sshApproved ? "administrator" : "")', native_tests)
        self.assertIn('value.emplace("ssh_port", sshApproved ? 22002 : 0)', native_tests)
        self.assertIn('message += "missing: " + key', json_contract)
        self.assertIn('message += "unexpected: " + key', json_contract)
        self.assertIn("edit->ReplaceSel(wide.c_str())", native_tests)
        self.assertIn("multiline WM_SETTEXT does not notify response validation", native_tests)
        self.assertIn("explicitly denied managed SSH approval blocks save and hides account", native_tests)

    def test_managed_ssh_has_no_file_or_shared_agent_fallback(self):
        source = (ROOT / "src/platform/Ssh.cpp").read_text()
        services = (ROOT / "src/platform/Services.cpp").read_text()
        apps = (ROOT / "src/platform/Applications.cpp").read_text()
        for forbidden in ("WriteNewFile(", "ReadSmallFile(", "RunProcess(", "WinHttp", "ssh-keygen", "CryptUnprotectData(",
                          "CreateProcess", "IdentityAgent", "ssh-add", "PrepareManagedSsh"):
            self.assertNotIn(forbidden, source)
        self.assertNotIn("LoadSshPrivateKey(", services)
        self.assertNotIn("SaveSshPrivateKey(", services)
        launch = apps[apps.index("void OpenSsh("):]
        self.assertLess(launch.index("StartManagedSsh(profile, preferences)"), launch.index("SshTargetFor("))
        session = (ROOT / "src/platform/SshSession.cpp").read_text()
        agent = (ROOT / "src/platform/SshAgent.cpp").read_text()
        for required in ("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "AssignProcessToJobObject", "IsProcessInJob",
                         "CRYPTPROTECT_UI_FORBIDDEN", "teliphones-ssh-request/2", "VerifySshCertificateSignature"):
            self.assertIn(required, session)
        for required in ("GetNamedPipeClientProcessId", "GetProcessId(client_)", "protocol_.destroy()",
                         "protocol_.reply(request)", "PIPE_REJECT_REMOTE_CLIENTS", "FILE_FLAG_FIRST_PIPE_INSTANCE"):
            self.assertIn(required, agent)
        protocol = (ROOT / "src/core/SshCrypto.cpp").read_text()
        self.assertIn("ValidateSshAuthentication(message, user_, certificate_, hostKey_)", protocol)
        self.assertLess(protocol.index("ValidateSshAuthentication(message, user_, certificate_, hostKey_)"),
                        protocol.index("const auto signature = key_->sign(message)"))
        self.assertIn("destroyed_ = protocol_.destroyed()", agent)
        helper = session[session.index("int RunSshConsole("):]
        self.assertLess(helper.index("ProtectSshProcess(GetCurrentProcess(), true)"), helper.index("CreateProcessW("))
        solution = (ROOT / "TELIPHONES.sln").read_text()
        self.assertIn('"TELIPHONES-SSH", "SshConsole.vcxproj"', solution)
        for configuration in ("Debug", "Release"):
            self.assertIn(f"{{FF47881E-AB14-4F8C-9212-15AAB265FA09}}.{configuration}|x64.Build.0", solution)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn("tlp::win::CloseManagedSsh(managedSshProfile)", main)
        action = main[main.index("void CMainDlg::OnOpenSsh()"):main.index("void CMainDlg::OnTimer(")]
        self.assertLess(action.index("RequireManagedSsh(profile)"), action.index("tlp::ResolveApp("))
        self.assertIn("tlp::win::OpenSsh(profile, session, preferences)", action)
        ssh_result = main[main.index("case OperationKind::Ssh:"):main.index("case OperationKind::Policy:")]
        self.assertNotIn("StartDisconnect(", ssh_result)
        self.assertNotIn("FinishClose(", ssh_result)

    def test_connection_health_popout_and_integrated_panel_are_wired(self):
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        self.assertRegex(resource, r"IDD_CONNECTION_HEALTH DIALOGEX 0, 0, 360, 240")
        for control in ("IDC_HEALTH_STATE", "IDC_HEALTH_AUTH", "IDC_HEALTH_GRAPH", "IDC_HEALTH_WARNING",
                        "IDC_HEALTH_HISTORY", "IDC_HEALTH_TOPMOST", "IDC_HEALTH_THRESHOLDS",
                        "IDC_HEALTH_INLINE_TEXT", "IDC_HEALTH_INLINE_GRAPH", "IDC_HEALTH_INLINE_HISTORY",
                        "IDC_SESSION_LOG", "IDC_SESSION_LOG_TEXT", "IDC_SESSION_LOG_EXPORT"):
            self.assertIn(control, resource)
        dialog = (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text()
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn("width - limitsDlu.Width() - rightMarginDlu.right", dialog)
        for source in (dialog, main):
            self.assertIn("DrawConnectionHealthGraph(", source)
        self.assertIn("ConnectionHealthSummary(display)", main)
        self.assertIn("healthDialog_.UpdateSnapshot(display)", main)
        self.assertIn('const bool showingActive = selected && active_ && selected->id == active_->profileId', main)
        self.assertIn("ShowWindow(SW_HIDE)", dialog)

    def test_diagnostics_sources_tests_and_export_are_registered(self):
        compiled = {
            item.attrib["Include"].replace("\\", "/")
            for item in project("SessionDiagnosticsTests.vcxproj").findall("ms:ItemGroup/ms:ClCompile", NS)
        }
        self.assertIn("tests/session_diagnostics_tests.cpp", compiled)
        self.assertIn("src/core/SessionDiagnostics.cpp", compiled)
        solution = (ROOT / "TELIPHONES.sln").read_text()
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn("SessionDiagnosticsTests.vcxproj", solution)
        self.assertIn("SessionDiagnosticsTests.exe", workflow)
        cmake = (ROOT / "CMakeLists.txt").read_text()
        self.assertIn("add_test(NAME session_diagnostics", cmake)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn("ReadSessionEvents", main)
        self.assertIn('"ws-" +', main)
        self.assertIn('"support-" +', main)
        viewer = (ROOT / "src/app/SessionLogDlg.cpp").read_text()
        self.assertIn("CFileDialog", viewer)
        self.assertIn("contents_.data() + offset", viewer)

    def test_connection_durations_share_snapshot_without_duplicate_countdowns(self):
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        dialog = (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text()
        monitor = (ROOT / "src/core/Monitor.cpp").read_text()
        self.assertIn("healthDialog_.UpdateSnapshot(display)", main)
        self.assertIn("ConnectionHealthSummary(display)", main)
        for field in ("ConnectedDurationText", "HealthyDurationText"):
            self.assertIn(f"tlp::{field}(snapshot)", dialog)
            self.assertIn(f"tlp::{field}(snapshot_)", dialog)
        self.assertIn("tlp::AuthorizationRemainingText(snapshot)", dialog)
        self.assertNotIn("state +=", main)
        self.assertNotIn("authorization still has", main)
        self.assertNotIn("FormatRemaining", monitor)
        self.assertIn('decision.summary = "Connected";', monitor)

    def test_responsive_desktop_layout_and_native_interactions_are_registered(self):
        source = (ROOT / "src/app/DesktopLayout.cpp").read_text()
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        block = resource.split("IDD_MAIN DIALOGEX", 1)[1].split("END", 1)[0]
        self.assertIn("WS_THICKFRAME", block)
        self.assertIn("WS_MAXIMIZEBOX", block)
        for feature in ("WS_EX_CONTROLPARENT", "WM_VSCROLL", "WM_MOUSEWHEEL", "RevealFocus",
                        "SetScrollInfo", "GetSystemMetricsForDpi", "1050", "620"):
            self.assertIn(feature, source)
        self.assertIn("WM_DPICHANGED", main)
        self.assertIn("history_.find(selected->id)", main)
        native = (ROOT / "tests/health_window_tests.cpp").read_text()
        for feature in ("1024", "1366", "1920", "96, 120, 144, 192",
                        "critical actions stay inside client area", "scrolled content is keyboard reachable",
                        "wheel scroll remains bounded", "Until revoked", "Expired"):
            self.assertIn(feature, native)
        app_sources = [node.get("Include") for node in project("HealthWindowTests.vcxproj").findall("ms:ItemGroup/ms:ClCompile", NS)]
        self.assertIn("src\\app\\DesktopLayout.cpp", app_sources)

    def test_secure_edge_profile_cleanup_is_owned_and_inactive_only(self):
        source = (ROOT / "src/platform/Applications.cpp").read_text()
        for invariant in (
            'L"\\\\SecureBrowser"',
            'L".teliphones-profile-owner"',
            'L".teliphones-profile-lock"',
            'TELIPHONES-SECURE-EDGE-PROFILE/1',
            "isSecureProfileLeaf(path.substr(root.size() + 1))",
            "FILE_ATTRIBUTE_REPARSE_POINT",
            "FILE_FLAG_OPEN_REPARSE_POINT",
            "accounting.ActiveProcesses != 0",
            "removeOwnedSecureProfileDirectory(session.userDataDirectory)",
        ):
            self.assertIn(invariant, source)
        self.assertIn("CreateFileW((path + L\"\\\\.teliphones-profile-lock\").c_str()", source)
        self.assertIn("if (lock == INVALID_HANDLE_VALUE) return false", source)

    def test_website_demo_disclaimer_and_keyboard_focus_survive_responsive_layout(self):
        website = ROOT.parents[1] / "website"
        page = (website / "demo/index.html").read_text(encoding="utf-8")
        script = (website / "assets/demo.js").read_text(encoding="utf-8")
        styles = (website / "assets/demo.css").read_text(encoding="utf-8")
        self.assertIn("Interactive demo • no PBX connection", page)
        self.assertIn("role=\"tablist\"", page)
        self.assertIn("function focusTab(name)", script)
        self.assertIn("focusTab(activeTab);", script)
        self.assertIn("Connection Health:", script)
        self.assertIn("position: sticky", styles)
        mobile = styles.split("@media (max-width: 460px)", 1)[1]
        self.assertNotIn(".demo-banner { position: static; }", mobile)
        for unsafe in ("fetch(", "XMLHttpRequest", "WebSocket", "eval(", "new Function"):
            self.assertNotIn(unsafe, script)

    def test_modeless_health_window_has_explicit_owner_and_native_lifecycle_tests(self):
        source = (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text()
        header = (ROOT / "src/app/ConnectionHealthDlg.h").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        block = resource.split("IDD_CONNECTION_HEALTH DIALOGEX", 1)[1].split("END", 1)[0]
        self.assertIn("WS_EX_APPWINDOW", block)
        self.assertNotIn("WS_EX_TOOLWINDOW", block)
        self.assertIn("WS_THICKFRAME", block)
        self.assertIn("CWnd* owner_", header)
        self.assertIn("Create(IDD_CONNECTION_HEALTH, owner_)", source)
        self.assertNotIn("GetParent())", source)
        self.assertIn("if (GetSafeHwnd()) return true;", source)
        self.assertIn("EnsureVisiblePosition();", source)
        self.assertIn("ShowWindow(IsIconic() ? SW_RESTORE : SW_SHOW)", source)
        self.assertIn("MonitorFromWindow(owner_->GetSafeHwnd(), MONITOR_DEFAULTTONEAREST)", source)
        self.assertIn("tlp::FitHealthWindow(", source)
        self.assertIn("SetForegroundWindow();", source)
        self.assertNotIn("EndDialog", source)
        self.assertNotIn("PostQuitMessage", source)
        self.assertNotIn("DoModal()", source.split("bool CConnectionHealthDlg::CreateMonitor()", 1)[1].split(
            "void CConnectionHealthDlg::UpdateSnapshot", 1)[0])
        project_file = ROOT / "HealthWindowTests.vcxproj"
        ET.parse(project_file)
        native_tests = (ROOT / "tests/health_window_tests.cpp").read_text()
        for scenario in ("main window remains visible and enabled", "explicit main-window owner",
                         "repeat opening reuses one window", "close leaves main usable",
                         "reopen restores minimized window", "safe recreation after destruction",
                         "hidden monitoring update does not reopen window"):
            self.assertIn(scenario, native_tests)
        self.assertIn("HealthWindowTests.vcxproj", (ROOT / "TELIPHONES.sln").read_text())
        self.assertIn("HealthWindowTests.exe", (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text())

    def test_project_inputs_exist(self):
        for name in ("TELIPHONES.vcxproj", "TeliphonesCoreTests.vcxproj", "SessionDiagnosticsTests.vcxproj"):
            with self.subTest(project=name):
                for group in project(name).findall("ms:ItemGroup", NS):
                    for item in group:
                        include = item.get("Include")
                        if include is not None and not item.tag.endswith("ProjectConfiguration"):
                            self.assertTrue((ROOT / include.replace("\\", "/")).is_file(), include)

    def test_release_uses_native_static_runtime_and_x64(self):
        app = project("TELIPHONES.vcxproj")
        release = "'$(Configuration)|$(Platform)'=='Release|x64'"
        groups = app.findall("ms:PropertyGroup", NS)
        config = next(group for group in groups if group.get("Condition") == release)
        self.assertEqual(config.findtext("ms:UseOfMfc", namespaces=NS), "Static")
        self.assertEqual(config.findtext("ms:PlatformToolset", namespaces=NS), "v143")
        for name in ("TELIPHONES.vcxproj", "TeliphonesCoreTests.vcxproj", "SessionDiagnosticsTests.vcxproj"):
            root = project(name)
            definitions = root.findall("ms:ItemDefinitionGroup", NS)
            release_definitions = next(group for group in definitions if group.get("Condition") == release)
            self.assertEqual(release_definitions.findtext("ms:ClCompile/ms:RuntimeLibrary", namespaces=NS), "MultiThreaded")
            self.assertIn("stdcpp17", [node.text for node in root.findall(".//ms:LanguageStandard", NS)])
            self.assertIn("MachineX64", [node.text for node in root.findall(".//ms:TargetMachine", NS)])
            self.assertIn("Sync", [node.text for node in root.findall(".//ms:ExceptionHandling", NS)])
            self.assertEqual(root.findtext(".//ms:OutDir", namespaces=NS), "$(SolutionDir)build\\$(Configuration)\\")
            self.assertIsNone(root.find(".//ms:CLRSupport", NS))
        for deps in app.findall(".//ms:AdditionalDependencies", NS):
            for library in ("uuid.lib", "shell32.lib", "comdlg32.lib", "advapi32.lib", "winhttp.lib", "wintrust.lib", "crypt32.lib", "bcrypt.lib", "iphlpapi.lib"):
                self.assertIn(library, deps.text.split(";"))

    def test_application_sdk_header_order(self):
        layout = (ROOT / "src/app/DesktopLayout.cpp").read_text()
        self.assertIn("#include <stdexcept>", layout)
        self.assertIn('throw std::runtime_error("A required TELIPHONES layout control is missing.")', layout)
        self.assertNotIn("tlp::Error", layout)
        applications = (ROOT / "src/platform/Applications.cpp").read_text()
        win = (ROOT / "src/platform/Win.h").read_text()
        self.assertIn("#include <windows.h>", win)
        self.assertLess(applications.index('#include "Win.h"'), applications.index("#include <shellapi.h>"))
        settings = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        self.assertLess(settings.index('#include "AppSettingsDlg.h"'), settings.index("#include <commdlg.h>"))
        installer = (ROOT / "src/platform/WireGuardInstaller.cpp").read_text()
        for header in ("shellapi.h", "winhttp.h", "wintrust.h"):
            self.assertLess(installer.index('#include "Win.h"'), installer.index(f"#include <{header}>"))

    def test_central_appearance_and_native_regressions_are_wired(self):
        source = (ROOT / "src/app/Appearance.cpp").read_text()
        settings = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        resource = (ROOT / "src/app/TELIPHONES.rc").read_text()
        for name in ("MainDlg", "AppSettingsDlg", "PairDlg", "SupportDlg", "ConnectionHealthDlg", "SessionLogDlg"):
            header = (ROOT / f"src/app/{name}.h").read_text()
            implementation = (ROOT / f"src/app/{name}.cpp").read_text()
            self.assertIn("public CAppearanceDialog", header)
            self.assertIn("CAppearanceDialog::OnInitDialog()", implementation)
        self.assertIn("IDC_APPEARANCE", resource)
        for choice in ("System (follow Windows)", "Light", "Dark"):
            self.assertIn(f'L"{choice}"', settings)
        for required in ("ColorValuesChanged", "PostMessageW(target", "SPI_GETHIGHCONTRAST",
                         "WM_SETTINGCHANGE", "WM_SYSCOLORCHANGE", "WM_THEMECHANGED",
                         "DrawComboItem", "PaintScrollbars", "WM_NCDESTROY",
                         "const bool visible = IsWindowVisible(root)"):
            self.assertIn(required, source)
        for private_api in ("AllowDarkModeForWindow", "SetPreferredAppMode", "DarkMode_Explorer", "MAKEINTRESOURCEA"):
            self.assertNotIn(private_api, source)
        self.assertNotIn("RGB(", (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text())
        self.assertIn("tlp::ui::Colours()", (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text())
        for name in ("TELIPHONES.vcxproj", "HealthWindowTests.vcxproj"):
            native = project(name)
            self.assertIn("src\\app\\Appearance.cpp", [node.get("Include") for node in native.findall(".//ms:ClCompile", NS)])
            for dependencies in native.findall(".//ms:AdditionalDependencies", NS):
                for library in ("uxtheme.lib", "dwmapi.lib", "windowsapp.lib"):
                    self.assertIn(library, dependencies.text.split(";"))
        app = (ROOT / "TELIPHONES.vcxproj").read_text()
        self.assertNotIn("TELIPHONES_APPEARANCE_TESTING", app)
        self.assertIn("TELIPHONES_APPEARANCE_TESTING", (ROOT / "HealthWindowTests.vcxproj").read_text())
        tests = (ROOT / "tests/health_window_tests.cpp").read_text()
        for scenario in ("SimulateSystemAppearance", "GraphAppearanceTests",
                         "theme switch never reopens hidden windows", "every currently open application dialog follows theme",
                         "96, 120, 144, 192", "WM_CTLCOLORDLG"):
            self.assertIn(scenario, tests)
        workflow = (ROOT.parents[1] / ".github/workflows/windows-build.yml").read_text()
        self.assertIn("cppwinrt\\winrt\\Windows.UI.ViewManagement.h", workflow)
        self.assertIn("cppwinrt\\winrt\\Windows.UI.h", workflow)
        self.assertIn("cppwinrt\\winrt\\Windows.Foundation.h", workflow)

    def test_appearance_review_regressions_are_registered(self):
        source = (ROOT / "src/app/Appearance.cpp").read_text()
        tests = (ROOT / "tests/health_window_tests.cpp").read_text()
        for header in ("winrt/Windows.UI.h", "winrt/Windows.Foundation.h", "cwctype", "utility"):
            self.assertIn(f"#include <{header}>", source)
        for case in ("owner-drawn menu supports unique keyboard mnemonic",
                     "duplicate menu mnemonics cycle to next match",
                     "menu mnemonics skip disabled items and escaped ampersands",
                     "high contrast updates both dropdown item and selection heights after font changes",
                     "long PBX name never paints into the adjacent column"):
            self.assertIn(case, tests)
        self.assertIn("WM_MENUCHAR", source)
        self.assertIn("WM_DPICHANGED_AFTERPARENT", source)
        self.assertIn("Header_GetItemRect(header, column, &cell)", source)
        self.assertNotIn("ListView_GetSubItemRect", source)
        self.assertIn("CB_SETITEMHEIGHT, static_cast<WPARAM>(-1)", source)
        self.assertLess(source.index("message == WM_SETFONT"), source.index("if (manager.highContrast_)"))
        health = (ROOT / "src/app/ConnectionHealthDlg.cpp").read_text()
        self.assertIn("Download: solid / Upload: dashed", health)
        self.assertIn("Latency: line / Jitter: dots", health)

    def test_captioned_windows_keep_native_frame_theming(self):
        source = (ROOT / "src/app/Appearance.cpp").read_text()
        self.assertIn("const bool nativeFrame = (style & WS_CAPTION) == WS_CAPTION;", source)
        self.assertIn("const bool nativeTheme = highContrast_ || nativeFrame;", source)
        self.assertIn('SetWindowTheme(window, nativeTheme ? nullptr : L"", nativeTheme ? nullptr : L"");', source)
        self.assertIn("DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE", source)

    def test_combo_selection_uses_shared_bounded_renderer(self):
        source = (ROOT / "src/app/Appearance.cpp").read_text()
        self.assertIn("selection.rcItem = info.rcItem;", source)
        self.assertIn("DrawComboItem(WM_DRAWITEM, reinterpret_cast<LPARAM>(&selection));", source)
        self.assertIn("const bool selected = !closedField", source)
        self.assertIn("&& !hideFocus", source)
        self.assertNotIn("DrawFocusRect(dc, &label)", source)
        tests = (ROOT / "tests/health_window_tests.cpp").read_text()
        self.assertIn("closed combo owner-draw preserves surface and respects hidden focus cues", tests)

    def test_installer_is_fixed_verified_and_does_not_change_profiles(self):
        source = (ROOT / "src/platform/WireGuardInstaller.cpp").read_text()
        for required in (
            'L"download.wireguard.com"', 'L"/windows-client/wireguard-amd64-1.1.1.msi"',
            "7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242",
            'L"WireGuard LLC"', "WINHTTP_FLAG_SECURE", "WINHTTP_OPTION_REDIRECT_POLICY_NEVER",
            "WTD_REVOKE_WHOLECHAIN", "WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT", "WINTRUST_ACTION_GENERIC_VERIFY_V2",
            "FILE_SHARE_READ", "CREATE_NEW", 'L"runas"', '"/norestart"', '"DO_NOT_LAUNCH=1"',
            "GetNativeSystemInfo", "PROCESSOR_ARCHITECTURE_AMD64", "CoInitializeEx",
        ):
            self.assertIn(required, source)
        for forbidden in (
            "SECURITY_FLAG_IGNORE", "WINHTTP_OPTION_SECURITY_FLAGS", "SaveProfiles(", "SavePreferences(",
            "RemoveTunnel(", "InstallTunnel(", "TerminateProcess(", "system(",
        ):
            self.assertNotIn(forbidden, source)
        main = (ROOT / "src/app/MainDlg.cpp").read_text()
        self.assertIn("RefreshWireGuard();", main)
        self.assertIn("if (saved) storedPreferences_ = dialog.preferences;", main)
        settings_return = main[main.index("bool CMainDlg::ShowAppSettings("):main.index("void CMainDlg::OnSettings()")]
        self.assertLess(settings_return.index("dialog.DoModal()"), settings_return.index("RefreshWireGuard();"))
        refresh = main[main.index("void CMainDlg::RefreshWireGuard()"):main.index("void CMainDlg::RemoveStaleTunnels()")]
        self.assertIn("UpdateButtons();", refresh)
        self.assertIn("bool usable = wireguard_.installed && wireguard_.trusted;", main)
        dialog = (ROOT / "src/app/AppSettingsDlg.cpp").read_text()
        self.assertIn("void CAppSettingsDlg::OnInstallWireGuard()", dialog)
        self.assertNotIn("InstallWireGuard(", dialog[:dialog.index("void CAppSettingsDlg::OnInstallWireGuard()")])
        for heading in ("Step 1: Applications", "Step 2: Secure connectivity", "Step 3: Get started"):
            self.assertIn(heading, dialog)

    def test_resources_and_manifest_are_wired_once(self):
        resource_dir = ROOT / "src" / "app"
        header = (resource_dir / "resource.h").read_text()
        declared = set(re.findall(r"^#define\s+(ID[CD]_[A-Z0-9_]+)\s+", header, re.MULTILINE))
        used = set()
        for path in resource_dir.iterdir():
            if path.suffix in (".cpp", ".h", ".rc"):
                used.update(re.findall(r"\bID[CD]_[A-Z0-9_]+\b", path.read_text()))
        self.assertEqual(used - declared - {"IDC_ARROW", "IDC_IBEAM"}, set())
        rc = (resource_dir / "TELIPHONES.rc").read_text()
        for name in ("IDD_MAIN", "IDD_PAIR", "IDD_SUPPORT", "IDD_APP_SETTINGS", "IDD_CONNECTION_HEALTH", "IDD_HEALTH_LIMITS", "IDD_SESSION_LOG"):
            self.assertRegex(rc, rf"\b{name}\s+DIALOGEX\b")
        for name in ("IDC_CONNECTION_HEALTH", "IDC_HEALTH_GRAPH", "IDC_HEALTH_HISTORY", "IDC_HEALTH_TOPMOST",
                     "IDC_HEALTH_THRESHOLDS", "IDC_HEALTH_LIMIT_LATENCY", "IDC_HEALTH_LIMIT_JITTER", "IDC_HEALTH_LIMIT_FAILURES"):
            self.assertIn(name, header)
        health_source = (resource_dir / "ConnectionHealthDlg.cpp").read_text()
        main_source = (resource_dir / "MainDlg.cpp").read_text()
        self.assertIn("ON_WM_DRAWITEM()", health_source)
        self.assertIn("SetWindowPos(preferences_.alwaysOnTop", health_source)
        self.assertIn("tlp::win::SaveHealthPreferences(preferences)", main_source)
        self.assertIn("std::thread([window, generation", main_source)
        self.assertIn("MeasureTcpProbe(address, tlp::ManagementProbePort(managementUrl), 1200)", main_source)
        self.assertIn("connectedProfile->pairing.guiUrl", main_source)
        self.assertNotIn("MeasureTcpProbe(address, 443, 1200)", main_source)
        self.assertNotIn("MeasureTcpProbe(address, 80, 1200)", main_source)
        self.assertIn("ReadWireGuardCounters(wgExecutable, tunnelName, peerPublicKey)", main_source)
        self.assertIn("The Connection Health monitor will keep checking; existing terminal windows are not closed.", main_source)
        self.assertIn("probes are not packet loss", health_source)
        self.assertIn("congestion not measured", health_source)
        self.assertNotIn("RT_MANIFEST", rc)
        app = project("TELIPHONES.vcxproj")
        manifests = app.findall(".//ms:AdditionalManifestFiles", NS)
        self.assertEqual(len(manifests), 1)
        self.assertIn("src\\app\\TELIPHONES.manifest", manifests[0].text)
        manifest = ET.parse(resource_dir / "TELIPHONES.manifest")
        privileges = manifest.find(".//{urn:schemas-microsoft-com:asm.v3}requestedExecutionLevel")
        self.assertEqual(privileges.get("level"), "asInvoker")
        self.assertEqual(privileges.get("uiAccess"), "false")

    def test_manifest_identities_match_x64_and_preserve_visual_styles(self):
        ns = {"asm": "urn:schemas-microsoft-com:asm.v1"}
        manifest = ET.parse(ROOT / "src/app/TELIPHONES.manifest").getroot()
        identity = manifest.find("asm:assemblyIdentity", ns)
        self.assertEqual(identity.get("processorArchitecture"), "amd64")
        self.assertEqual(identity.get("type"), "win32")
        controls = manifest.findall("asm:dependency/asm:dependentAssembly/asm:assemblyIdentity", ns)
        self.assertEqual(len(controls), 1)
        self.assertEqual(controls[0].attrib, {
            "type": "win32",
            "name": "Microsoft.Windows.Common-Controls",
            "version": "6.0.0.0",
            "processorArchitecture": "amd64",
            "publicKeyToken": "6595b64144ccf1df",
            "language": "*",
        })
        dpi = manifest.find(".//{http://schemas.microsoft.com/SMI/2016/WindowsSettings}dpiAwareness")
        self.assertEqual(dpi.text, "PerMonitorV2")

    def test_custom_manifest_is_the_only_dpi_configuration_source(self):
        app = project("TELIPHONES.vcxproj")
        settings = app.findall(".//ms:Manifest/ms:EnableDpiAwareness", NS)
        self.assertEqual(len(settings), 1)
        self.assertEqual(settings[0].text, "false")
        manifest = ET.parse(ROOT / "src/app/TELIPHONES.manifest").getroot()
        for name, namespace, value in (
            ("dpiAware", "http://schemas.microsoft.com/SMI/2005/WindowsSettings", "true/pm"),
            ("dpiAwareness", "http://schemas.microsoft.com/SMI/2016/WindowsSettings", "PerMonitorV2"),
        ):
            with self.subTest(declaration=name):
                declarations = [
                    node for node in manifest.iter()
                    if node.tag.rsplit("}", 1)[-1] == name
                ]
                self.assertEqual(len(declarations), 1)
                self.assertEqual(declarations[0].tag, f"{{{namespace}}}{name}")
                self.assertEqual(declarations[0].text, value)


if __name__ == "__main__":
    unittest.main()
