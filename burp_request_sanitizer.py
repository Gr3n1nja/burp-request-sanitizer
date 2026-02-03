from burp import IBurpExtender, IContextMenuFactory, IExtensionStateListener
from javax.swing import (
    JMenuItem,
    JOptionPane,
    JTextArea,
    JScrollPane,
    JPanel,
    JButton,
    JFileChooser,
    JLabel,
    BoxLayout,
    JTextField,
    JDialog,
)
from java.awt import BorderLayout, Dimension, Toolkit
from java.awt.datatransfer import StringSelection
from java.awt.event import ActionListener
from java.util import ArrayList
from java.io import File
from java.lang import System as JavaSystem

import binascii
import hashlib
import os
import re
import time
import traceback


PLACEHOLDER_PREFIX = "__SANITIZED_"

try:
    unicode
except NameError:
    unicode = str


def to_unicode(value):
    if value is None:
        return u""
    if isinstance(value, unicode):
        return value
    try:
        # Python 2/Jython: `str` is bytes; Python 3: `str` is unicode (handled above)
        if isinstance(value, str) and str is not unicode:
            try:
                return value.decode("utf-8", "replace")
            except Exception:
                return unicode(value)
    except Exception:
        pass
    try:
        return unicode(value)
    except Exception:
        try:
            return unicode(str(value), "utf-8", "replace")
        except Exception:
            return u""


def to_utf8_bytes(value):
    if value is None:
        return b""
    if isinstance(value, bytearray):
        try:
            return bytes(value)
        except Exception:
            return str(value)
    try:
        if isinstance(value, unicode):
            return value.encode("utf-8", "replace")
    except Exception:
        pass
    try:
        if isinstance(value, bytes):
            return value
    except Exception:
        pass
    try:
        return str(value).encode("utf-8", "replace")
    except Exception:
        return b""


def get_user_home():
    try:
        home = JavaSystem.getProperty("user.home")
        if home:
            return str(home)
    except Exception:
        pass
    try:
        return os.path.expanduser("~")
    except Exception:
        return "."


def get_temp_dir():
    try:
        tmp = JavaSystem.getProperty("java.io.tmpdir")
        if tmp:
            return str(tmp)
    except Exception:
        pass
    return "/tmp"


def get_export_dir():
    # Prefer /tmp when available (macOS/Linux). Fall back to OS temp (Windows).
    try:
        if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK):
            return "/tmp"
    except Exception:
        pass
    return get_temp_dir()


def default_export_path(prefix, suffix):
    try:
        timestamp = str(int(time.time()))
    except Exception:
        timestamp = "0"
    filename = prefix + timestamp + suffix
    return os.path.join(get_export_dir(), filename)


def write_text_file(path, content):
    with open(path, "wb") as f:
        f.write(to_utf8_bytes(content))


def copy_to_clipboard(text):
    try:
        clipboard = Toolkit.getDefaultToolkit().getSystemClipboard()
        selection = StringSelection(to_unicode(text))
        clipboard.setContents(selection, None)
        return True
    except Exception:
        return False


class CopyActionListener(ActionListener):
    def __init__(self, content, parent=None):
        self.content = content
        self.parent = parent

    def actionPerformed(self, event):
        try:
            copy_to_clipboard(self.content)
            JOptionPane.showMessageDialog(
                self.parent,
                "Copied to clipboard!",
                "Success",
                JOptionPane.INFORMATION_MESSAGE,
            )
        except Exception as e:
            JOptionPane.showMessageDialog(
                self.parent, "Error: " + str(e), "Error", JOptionPane.ERROR_MESSAGE
            )


class ExportActionListener(ActionListener):
    def __init__(self, content, default_filename, parent=None):
        self.content = content
        self.default_filename = default_filename
        self.parent = parent

    def actionPerformed(self, event):
        try:
            chooser = JFileChooser()
            chooser.setSelectedFile(File(to_unicode(self.default_filename)))
            ret = chooser.showSaveDialog(self.parent)
            if ret == JFileChooser.APPROVE_OPTION:
                filepath = chooser.getSelectedFile().getAbsolutePath()
                try:
                    write_text_file(filepath, self.content)
                    copy_to_clipboard(filepath)
                    JOptionPane.showMessageDialog(
                        self.parent,
                        "Exported to:\n"
                        + filepath
                        + "\n\nPath copied to clipboard.",
                        "Success",
                        JOptionPane.INFORMATION_MESSAGE,
                    )
                except Exception as e:
                    JOptionPane.showMessageDialog(
                        self.parent,
                        "Error writing file: " + str(e),
                        "Error",
                        JOptionPane.ERROR_MESSAGE,
                    )
        except Exception as e:
            JOptionPane.showMessageDialog(
                self.parent,
                "Error during export: " + str(e),
                "Error",
                JOptionPane.ERROR_MESSAGE,
            )


class FunctionActionListener(ActionListener):
    def __init__(self, fn):
        self.fn = fn

    def actionPerformed(self, event):
        self.fn(event)


class BurpExtender(IBurpExtender, IContextMenuFactory, IExtensionStateListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Request Sanitizer")
        callbacks.registerContextMenuFactory(self)
        callbacks.registerExtensionStateListener(self)

        self.custom_patterns = []
        self.value_map = {}
        self.redaction_map = {}
        self.last_error = None

        home = get_user_home()
        self.config_file = os.path.join(home, ".burp_request_sanitizer_patterns.txt")
        self.secret_file = os.path.join(home, ".burp_request_sanitizer_secret.txt")
        self.secret = self.load_or_create_secret()

        self.load_patterns()

        print("Request Sanitizer loaded.")
        print("Right-click requests to see sanitization options.")

    def extensionUnloaded(self):
        print("Request Sanitizer unloaded.")

    def load_or_create_secret(self):
        try:
            if os.path.exists(self.secret_file):
                with open(self.secret_file, "r") as f:
                    s = f.read().strip()
                    if s:
                        return s
        except Exception as e:
            print("Could not load secret: " + str(e))

        try:
            rnd = os.urandom(32)
            secret = binascii.hexlify(rnd)
            if not isinstance(secret, str):
                try:
                    secret = secret.decode("utf-8")
                except Exception:
                    secret = str(secret)
            with open(self.secret_file, "w") as f:
                f.write(secret)
            try:
                os.chmod(self.secret_file, int("600", 8))
            except Exception:
                pass
            return secret
        except Exception as e:
            print("Could not create secret: " + str(e))
            return "fallback-secret"

    def load_patterns(self):
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, "r") as f:
                    self.custom_patterns = [line.strip() for line in f if line.strip()]
                if self.custom_patterns:
                    print("Loaded " + str(len(self.custom_patterns)) + " custom pattern(s)")
        except Exception as e:
            print("Could not load patterns: " + str(e))
            self.custom_patterns = []

    def save_patterns(self):
        try:
            with open(self.config_file, "wb") as f:
                for pattern in self.custom_patterns:
                    f.write(to_utf8_bytes(to_unicode(pattern) + u"\n"))
            return True
        except Exception as e:
            print("Could not save patterns: " + str(e))
            return False

    def createMenuItems(self, invocation):
        menu_list = ArrayList()
        try:
            sanitize_item = JMenuItem(
                "Sanitize & Preview",
                actionPerformed=lambda x: self.analyze_requests(invocation, quick=False),
            )
            menu_list.add(sanitize_item)

            quick_item = JMenuItem(
                "Quick Export to /tmp (or OS temp)",
                actionPerformed=lambda x: self.analyze_requests(invocation, quick=True),
            )
            menu_list.add(quick_item)

            config_item = JMenuItem(
                "Configure Patterns", actionPerformed=lambda x: self.show_config()
            )
            menu_list.add(config_item)
        except Exception as e:
            print("Error creating menu items: " + str(e))
        return menu_list

    def show_config(self):
        try:
            current_patterns = (
                u"\n".join([to_unicode(p) for p in self.custom_patterns])
                if self.custom_patterns
                else u""
            )
            panel = JPanel(BorderLayout())

            info_panel = JPanel()
            info_panel.setLayout(BoxLayout(info_panel, BoxLayout.Y_AXIS))
            info_panel.add(JLabel("Custom patterns to sanitize (one per line):"))
            info_panel.add(
                JLabel("Examples: MyCompany, ProjectName, InternalAPI, secret-domain.com")
            )
            panel.add(info_panel, BorderLayout.NORTH)

            text_area = JTextArea(current_patterns, 15, 50)
            text_area.setLineWrap(True)
            scroll = JScrollPane(text_area)
            panel.add(scroll, BorderLayout.CENTER)

            result = JOptionPane.showConfirmDialog(
                None,
                panel,
                "Custom Patterns Configuration",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE,
            )

            if result == JOptionPane.OK_OPTION:
                text = text_area.getText()
                self.custom_patterns = [p.strip() for p in text.split("\n") if p.strip()]
                if self.save_patterns():
                    JOptionPane.showMessageDialog(
                        None,
                        "Saved " + str(len(self.custom_patterns)) + " pattern(s)",
                        "Success",
                        JOptionPane.INFORMATION_MESSAGE,
                    )
                else:
                    JOptionPane.showMessageDialog(
                        None,
                        "Failed to save patterns",
                        "Error",
                        JOptionPane.ERROR_MESSAGE,
                    )
        except Exception as e:
            print("Error in show_config: " + str(e))
            JOptionPane.showMessageDialog(
                None, "Error: " + str(e), "Error", JOptionPane.ERROR_MESSAGE
            )

    def analyze_requests(self, invocation, quick=False):
        try:
            messages = invocation.getSelectedMessages()
            if not messages:
                JOptionPane.showMessageDialog(
                    None, "No requests selected", "Error", JOptionPane.ERROR_MESSAGE
                )
                return

            result = self.perform_sanitization(messages)
            if not result:
                msg = u"Failed to sanitize requests"
                if self.last_error:
                    msg += u"\n\nDetails:\n" + to_unicode(self.last_error)
                JOptionPane.showMessageDialog(
                    None, msg, "Error", JOptionPane.ERROR_MESSAGE
                )
                return

            content = result["content"]
            num_requests = result["count"]

            if quick:
                self.quick_export(content, num_requests)
            else:
                self.show_sanitized_dialog(content, num_requests)
        except Exception as e:
            print("Error in analyze_requests: " + str(e))
            JOptionPane.showMessageDialog(
                None, "Error: " + str(e), "Error", JOptionPane.ERROR_MESSAGE
            )

    def perform_sanitization(self, messages):
        try:
            self.last_error = None
            self.value_map = {}
            self.redaction_map = {}

            scope_domains = self.get_domains_from_messages(messages)
            all_output = []

            for idx, http_traffic in enumerate(messages):
                try:
                    request_bytes = http_traffic.getRequest()
                    response_bytes = http_traffic.getResponse()
                    http_service = http_traffic.getHttpService()

                    target_host = http_service.getHost() if http_service else ""
                    if target_host and target_host not in scope_domains:
                        scope_domains.append(target_host)

                    request_info = self._helpers.analyzeRequest(http_traffic)
                    headers = request_info.getHeaders()
                    body_offset = request_info.getBodyOffset()
                    request_str = self.bytes_to_string(request_bytes) if request_bytes else ""
                    body = request_str[body_offset:] if request_str and body_offset < len(request_str) else ""

                    sanitized_headers = self.sanitize_headers(headers, target_host, scope_domains)
                    sanitized_body = self.sanitize_text(body, target_host, scope_domains)

                    sanitized_request = u"\n".join(sanitized_headers)
                    if sanitized_body:
                        sanitized_request += u"\n\n" + sanitized_body

                    sanitized_response = ""
                    if response_bytes:
                        response_info = self._helpers.analyzeResponse(response_bytes)
                        resp_headers = response_info.getHeaders()
                        resp_body_offset = response_info.getBodyOffset()
                        response_str = self.bytes_to_string(response_bytes)
                        resp_body = (
                            response_str[resp_body_offset:]
                            if response_str and resp_body_offset < len(response_str)
                            else ""
                        )

                        sanitized_resp_headers = self.sanitize_headers(
                            resp_headers, target_host, scope_domains
                        )
                        sanitized_resp_body = self.sanitize_text(
                            resp_body, target_host, scope_domains
                        )

                        sanitized_response = u"\n".join(sanitized_resp_headers)
                        if sanitized_resp_body:
                            sanitized_response += u"\n\n" + sanitized_resp_body

                    output = u"=" * 80 + u"\n"
                    output += u"REQUEST #" + to_unicode(idx + 1) + u"\n"
                    output += u"=" * 80 + u"\n\n"
                    output += u"--- REQUEST ---\n"
                    output += sanitized_request + u"\n\n"
                    if sanitized_response:
                        output += u"--- RESPONSE ---\n"
                        output += sanitized_response + u"\n\n"

                    all_output.append(output)
                except Exception as e:
                    err = "Error processing request " + str(idx + 1) + ": " + str(e)
                    print(err)
                    try:
                        print(traceback.format_exc())
                    except Exception:
                        pass
                    try:
                        self.last_error = err + "\n" + traceback.format_exc()
                    except Exception:
                        self.last_error = err
                    continue

            final_content = u"".join(all_output) if all_output else None
            if not final_content:
                return None
            return {"content": final_content, "count": len(messages)}
        except Exception as e:
            err = "Error in perform_sanitization: " + str(e)
            print(err)
            try:
                err = err + "\n" + traceback.format_exc()
                print(traceback.format_exc())
            except Exception:
                pass
            self.last_error = err
            return None

    def get_domains_from_messages(self, messages):
        domains = []
        seen = set()
        try:
            for msg in messages:
                svc = msg.getHttpService()
                if not svc:
                    continue
                host = svc.getHost()
                if not host:
                    continue
                h = to_unicode(host).strip().lower()
                if h and h not in seen:
                    seen.add(h)
                    domains.append(h)
        except Exception:
            pass
        return domains

    def bytes_to_string(self, b):
        try:
            return self._helpers.bytesToString(b)
        except Exception:
            try:
                return b.tostring()
            except Exception:
                try:
                    return str(b)
                except Exception:
                    return ""

    def quick_export(self, content, num_requests):
        try:
            base_dir = "/tmp" if os.path.isdir("/tmp") else get_temp_dir()
            timestamp = str(int(time.time()))
            txt_path = os.path.join(base_dir, "burp_sanitized_" + timestamp + ".txt")
            map_path = os.path.join(base_dir, "burp_redaction_map_" + timestamp + ".txt")

            write_text_file(txt_path, content)

            map_saved = False
            if self.redaction_map:
                try:
                    write_text_file(map_path, self.generate_redaction_map())
                    map_saved = True
                except Exception as e:
                    print("Could not save redaction map: " + str(e))

            copy_to_clipboard(txt_path)

            msg = "Saved " + str(num_requests) + " request(s)\n\n"
            msg += "Directory:\n" + base_dir + "\n\n"
            msg += "Sanitized file:\n" + os.path.basename(txt_path)
            if map_saved:
                msg += "\n\nRedaction map:\n" + os.path.basename(map_path)
            msg += "\n\nSanitized file path copied to clipboard:\n" + txt_path
            JOptionPane.showMessageDialog(
                None, msg, "Quick Export Complete", JOptionPane.INFORMATION_MESSAGE
            )
        except Exception as e:
            print("Error in quick_export: " + str(e))
            JOptionPane.showMessageDialog(
                None, "Error: " + str(e), "Error", JOptionPane.ERROR_MESSAGE
            )

    def show_sanitized_dialog(self, content, num_requests):
        try:
            dialog = JDialog()
            dialog.setTitle("Sanitized " + str(num_requests) + " request(s)")

            panel = JPanel()
            panel.setLayout(BorderLayout())

            content_u = to_unicode(content)
            text_area = JTextArea(content_u, 40, 120)
            text_area.setEditable(False)
            text_area.setLineWrap(False)
            scroll_pane = JScrollPane(text_area)
            scroll_pane.setPreferredSize(Dimension(1000, 700))

            search_panel = JPanel()
            search_label = JLabel("Search:")
            search_field = JTextField(30)
            find_next_button = JButton("Find Next")
            search_status = JLabel("")

            search_state = {"query": None, "next_index": 0}

            def find_next(_evt):
                q = to_unicode(search_field.getText()).strip()
                if not q:
                    search_status.setText("")
                    return

                haystack = to_unicode(text_area.getText())
                hay_lower = haystack.lower()
                q_lower = q.lower()

                start = 0
                if search_state["query"] == q:
                    start = search_state["next_index"]

                idx = hay_lower.find(q_lower, start)
                if idx == -1 and start != 0:
                    idx = hay_lower.find(q_lower, 0)

                if idx == -1:
                    search_status.setText("Not found")
                    search_state["query"] = q
                    search_state["next_index"] = 0
                    return

                end = idx + len(q)
                try:
                    text_area.requestFocusInWindow()
                except Exception:
                    pass
                try:
                    text_area.select(idx, end)
                except Exception:
                    pass

                search_state["query"] = q
                search_state["next_index"] = end
                search_status.setText("Match at " + str(idx + 1))

            find_next_button.addActionListener(FunctionActionListener(find_next))
            search_field.addActionListener(FunctionActionListener(find_next))

            search_panel.add(search_label)
            search_panel.add(search_field)
            search_panel.add(find_next_button)
            search_panel.add(search_status)

            button_panel = JPanel()

            copy_button = JButton("Copy to Clipboard")
            copy_button.addActionListener(CopyActionListener(content_u, dialog))
            button_panel.add(copy_button)

            export_txt_button = JButton("Export Sanitized (Plain Text)")
            export_txt_button.addActionListener(
                ExportActionListener(
                    content_u, default_export_path("burp_sanitized_", ".txt"), dialog
                )
            )
            button_panel.add(export_txt_button)

            export_xml_button = JButton("Export Sanitized (XML)")
            xml_content = self.convert_to_xml(content, num_requests)
            export_xml_button.addActionListener(
                ExportActionListener(
                    xml_content, default_export_path("burp_sanitized_", ".xml"), dialog
                )
            )
            button_panel.add(export_xml_button)

            if self.redaction_map:
                export_map_button = JButton("Export Redaction Map")
                map_content = self.generate_redaction_map()
                export_map_button.addActionListener(
                    ExportActionListener(
                        map_content,
                        default_export_path("burp_redaction_map_", ".txt"),
                        dialog,
                    )
                )
                button_panel.add(export_map_button)

            close_button = JButton("Close")

            def close_dialog(_evt):
                try:
                    dialog.dispose()
                except Exception:
                    pass

            close_button.addActionListener(FunctionActionListener(close_dialog))
            button_panel.add(close_button)

            panel.add(search_panel, BorderLayout.NORTH)
            panel.add(scroll_pane, BorderLayout.CENTER)
            panel.add(button_panel, BorderLayout.SOUTH)

            dialog.getContentPane().add(panel)
            dialog.setModal(True)
            dialog.pack()
            dialog.setLocationRelativeTo(None)
            try:
                copy_button.requestFocusInWindow()
            except Exception:
                pass
            dialog.setVisible(True)
        except Exception as e:
            print("Error in show_sanitized_dialog: " + str(e))
            JOptionPane.showMessageDialog(
                None, "Error: " + str(e), "Error", JOptionPane.ERROR_MESSAGE
            )

    def convert_to_xml(self, content, num_requests):
        try:
            xml = u'<?xml version="1.0" encoding="UTF-8"?>\n'
            xml += u'<sanitized-requests count="' + to_unicode(num_requests) + u'">\n'

            parts = re.split(r"={80}\nREQUEST #\d+\n={80}\n\n", content)
            for part in parts:
                section = part.strip()
                if not section:
                    continue

                req = u""
                resp = u""
                if "--- REQUEST ---" in section:
                    sec_parts = section.split("--- RESPONSE ---", 1)
                    req = sec_parts[0].replace("--- REQUEST ---", "").strip()
                    if len(sec_parts) > 1:
                        resp = sec_parts[1].strip()
                else:
                    req = section

                xml += u"  <item>\n"
                xml += u"    <request><![CDATA[\n" + to_unicode(req) + u"\n    ]]></request>\n"
                if resp:
                    xml += u"    <response><![CDATA[\n" + to_unicode(resp) + u"\n    ]]></response>\n"
                xml += u"  </item>\n"

            xml += u"</sanitized-requests>\n"
            return xml
        except Exception as e:
            print("Error converting to XML: " + str(e))
            return u'<?xml version="1.0" encoding="UTF-8"?>\n<error>Failed to convert</error>'

    def generate_redaction_map(self):
        try:
            content = u"REDACTION MAP (KEEP LOCAL - DO NOT SHARE)\n"
            content += u"=" * 80 + u"\n\n"
            content += u"This file maps sanitized values back to original values.\n"
            content += u"If you share this file, you defeat sanitization.\n\n"
            content += u"=" * 80 + u"\n\n"

            for fake, real in sorted(self.redaction_map.items()):
                content += to_unicode(fake) + u" -> " + to_unicode(real) + u"\n"
            return content
        except Exception as e:
            print("Error generating redaction map: " + str(e))
            return u"Error generating redaction map"

    def sanitize_headers(self, headers, target_host, scope_domains):
        try:
            sanitized = []
            for header in headers:
                sanitized.append(
                    self.sanitize_text(header, target_host, scope_domains, is_header=True)
                )
            return sanitized
        except Exception as e:
            print("Error sanitizing headers: " + str(e))
            return headers

    def canonicalize_value(self, value, value_type):
        try:
            v = value
            try:
                if isinstance(v, unicode):
                    v = v
                else:
                    v = str(v)
            except Exception:
                v = str(value)

            v = v.strip()
            t = (value_type or "").lower()
            if t in ["domain", "email", "custom"]:
                return v.lower()
            return v
        except Exception:
            try:
                return str(value)
            except Exception:
                return ""

    def hash_token(self, s):
        try:
            if not isinstance(s, str):
                try:
                    s = s.encode("utf-8", "ignore")
                except Exception:
                    s = str(s)
            digest = hashlib.sha256(s).hexdigest()
            return digest[:16].upper()
        except Exception:
            return "HASHERROR00000000"

    def generate_fake_value(self, original, value_type):
        try:
            if original is None:
                original = ""
            try:
                if isinstance(original, unicode):
                    o = original
                else:
                    o = str(original)
            except Exception:
                o = str(original)

            if o.startswith(PLACEHOLDER_PREFIX):
                return o

            canonical = self.canonicalize_value(o, value_type)
            key = (str(value_type or "text"), canonical)
            if key in self.value_map:
                return self.value_map[key]

            token = self.hash_token(self.secret + "|" + key[0] + "|" + canonical)
            fake = PLACEHOLDER_PREFIX + str(value_type or "TEXT").upper() + "_" + token + "__"

            self.value_map[key] = fake
            if fake not in self.redaction_map:
                self.redaction_map[fake] = o
            return fake
        except Exception as e:
            print("Error generating fake value: " + str(e))
            return PLACEHOLDER_PREFIX + "ERROR__"

    def sanitize_text(self, text, target_host="", scope_domains=None, is_header=False):
        if not text:
            return ""

        if scope_domains is None:
            scope_domains = []

        text_str = to_unicode(text)

        try:
            # Host/domain replacement (only for domains we saw in selection)
            if target_host:
                text_str = re.sub(
                    re.escape(to_unicode(target_host)),
                    lambda m: self.generate_fake_value(m.group(0), "domain"),
                    text_str,
                    flags=re.IGNORECASE,
                )

            for domain in scope_domains:
                if not domain:
                    continue
                text_str = re.sub(
                    re.escape(to_unicode(domain)),
                    lambda m: self.generate_fake_value(m.group(0), "domain"),
                    text_str,
                    flags=re.IGNORECASE,
                )

            # Custom literal patterns (case-insensitive)
            for pattern in self.custom_patterns:
                if not pattern:
                    continue
                escaped = re.escape(pattern)
                text_str = re.sub(
                    escaped,
                    lambda m: self.generate_fake_value(m.group(0), "custom"),
                    text_str,
                    flags=re.IGNORECASE,
                )

            if is_header:
                # Host header (preserve port)
                text_str = re.sub(
                    r"^(Host:\s*)([^\r\n:]+)(:\d{2,5})?$",
                    lambda m: m.group(1)
                    + self.generate_fake_value(m.group(2), "domain")
                    + (m.group(3) or ""),
                    text_str,
                    flags=re.IGNORECASE,
                )

                # Origin/Referer: replace host part if URL
                text_str = re.sub(
                    r"^((?:Origin|Referer):\s*)(https?://)([^/\r\n:]+)",
                    lambda m: m.group(1)
                    + m.group(2)
                    + self.generate_fake_value(m.group(3), "domain"),
                    text_str,
                    flags=re.IGNORECASE,
                )

                # Origin without scheme (rare)
                text_str = re.sub(
                    r"^(Origin:\s*)([^\r\n/]+)$",
                    lambda m: m.group(1) + self.generate_fake_value(m.group(2), "domain"),
                    text_str,
                    flags=re.IGNORECASE,
                )

            # Authorization headers
            text_str = re.sub(
                r"(Authorization:\s*Bearer\s+)([^\s\r\n]+)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                text_str,
                flags=re.IGNORECASE,
            )
            text_str = re.sub(
                r"(Authorization:\s*Basic\s+)([^\s\r\n]+)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                text_str,
                flags=re.IGNORECASE,
            )

            # API key headers with spaces/hyphens/underscores (e.g. "API Key: xxx", "vauth-key: xxx")
            text_str = re.sub(
                r"(?i)\b((?:x-)?api\s*key|api[-_ ]?key|apikey|vauth[-_ ]?key|auth[-_ ]?key)(\s*:\s*)([^\r\n]+)",
                lambda m: m.group(1) + m.group(2) + self.generate_fake_value(m.group(3), "token"),
                text_str,
            )

            def replace_cookie_header(m):
                cookie_str = m.group(2)
                parts = cookie_str.split(";")
                new_parts = []
                for part in parts:
                    part = part.strip()
                    if "=" in part:
                        name, value = part.split("=", 1)
                        new_parts.append(name + "=" + self.generate_fake_value(value, "session"))
                    else:
                        new_parts.append(part)
                return m.group(1) + u"; ".join(new_parts)

            def replace_set_cookie_header(m):
                cookie_str = m.group(2)
                parts = cookie_str.split(";")
                new_parts = []
                for i, part in enumerate(parts):
                    part = part.strip()
                    if i == 0 and "=" in part:
                        name, value = part.split("=", 1)
                        new_parts.append(name + "=" + self.generate_fake_value(value, "session"))
                        continue
                    if "=" in part:
                        name, value = part.split("=", 1)
                        if name.strip().lower() == "domain":
                            new_parts.append(name + "=" + self.generate_fake_value(value, "domain"))
                        else:
                            new_parts.append(part)
                    else:
                        new_parts.append(part)
                return m.group(1) + u"; ".join(new_parts)

            text_str = re.sub(
                r"(Cookie:\s*)([^\r\n]+)",
                replace_cookie_header,
                text_str,
                flags=re.IGNORECASE,
            )
            text_str = re.sub(
                r"(Set-Cookie:\s*)([^\r\n]+)",
                replace_set_cookie_header,
                text_str,
                flags=re.IGNORECASE,
            )

            # Common token headers
            token_headers = [
                r"X-API-Key",
                r"X-Auth-Token",
                r"X-Access-Token",
                r"X-CSRF-Token",
                r"X-Amz-Security-Token",
                r"X-Amz-Credential",
                r"X-Amz-Signature",
                r"X-Amz-Date",
                r"Api-Key",
            ]
            for h in token_headers:
                text_str = re.sub(
                    r"(" + h + r":\s*)([^\r\n]+)",
                    lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                    text_str,
                    flags=re.IGNORECASE,
                )

            # JWT-like tokens
            text_str = re.sub(
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,}\b",
                lambda m: self.generate_fake_value(m.group(0), "jwt"),
                text_str,
            )

            # URL-encoded params
            text_str = re.sub(
                r"(?i)(password=)([^&\s\r\n]{1,200})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "password"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(username=)([^&\s\r\n]{1,200})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "username"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(user=)([^&\s\r\n]{1,200})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "username"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(email=)([^&\s\r\n]{1,200})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "email"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(token=)([^&\s\r\n]{1,400})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(access_token=)([^&\s\r\n]{1,400})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(refresh_token=)([^&\s\r\n]{1,400})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "token"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(api_key=)([^&\s\r\n]{1,200})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "api_key"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)((?:api[-_ ]?key|apikey|apiKey|vauth[-_ ]?key|auth[-_ ]?key)=)([^&\s\r\n]{1,400})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "api_key"),
                text_str,
            )
            text_str = re.sub(
                r"(?i)(secret=)([^&\s\r\n]{1,400})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "secret"),
                text_str,
            )

            # JSON-ish / log-ish key-value patterns
            text_str = re.sub(
                r'(?i)(["\']?(?:password|passwd|pwd|pass)["\']?\s*[:=]\s*["\'])([^"\']{1,400})(["\'])',
                lambda m: m.group(1)
                + self.generate_fake_value(m.group(2), "password")
                + m.group(3),
                text_str,
            )
            text_str = re.sub(
                r'(?i)(["\']?(?:username|user|login)["\']?\s*[:=]\s*["\'])([^"\']{1,200})(["\'])',
                lambda m: m.group(1)
                + self.generate_fake_value(m.group(2), "username")
                + m.group(3),
                text_str,
            )
            text_str = re.sub(
                r'(?i)(["\']?(?:api[-_]?key|apikey|api_secret)["\']?\s*[:=]\s*["\'])([^"\']{1,400})(["\'])',
                lambda m: m.group(1)
                + self.generate_fake_value(m.group(2), "api_key")
                + m.group(3),
                text_str,
            )
            text_str = re.sub(
                r'(?i)(["\']?(?:token|access_token|refresh_token|auth_token|bearer)["\']?\s*[:=]\s*["\'])([^"\']{1,800})(["\'])',
                lambda m: m.group(1)
                + self.generate_fake_value(m.group(2), "token")
                + m.group(3),
                text_str,
            )
            text_str = re.sub(
                r'(?i)(["\']?(?:secret|client_secret|private_key)["\']?\s*[:=]\s*["\'])([^"\']{1,800})(["\'])',
                lambda m: m.group(1)
                + self.generate_fake_value(m.group(2), "secret")
                + m.group(3),
                text_str,
            )

            # Emails anywhere (use placeholder that does NOT look like an email)
            text_str = re.sub(
                r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
                lambda m: self.generate_fake_value(m.group(0), "email"),
                text_str,
            )

            # UUIDs anywhere
            text_str = re.sub(
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                lambda m: self.generate_fake_value(m.group(0), "uuid"),
                text_str,
            )

            # Numeric IDs (basic)
            text_str = re.sub(
                r'(?i)(["\']?(?:user_?id|userId|account_?id|accountId|customer_?id|customerId)["\']?\s*[:=]\s*["\']?)([0-9]{1,20})(["\']?)',
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "id") + m.group(3),
                text_str,
            )

            # Credit cards / phones
            text_str = re.sub(
                r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
                lambda m: self.generate_fake_value(m.group(0), "cc"),
                text_str,
            )
            text_str = re.sub(
                r"\+?1?[-.\s]?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b",
                lambda m: self.generate_fake_value(m.group(0), "phone"),
                text_str,
            )

            # IPv4 (any) and IPv6 (basic)
            def repl_ipv4(m):
                ip = m.group(0)
                try:
                    parts = ip.split(".")
                    if len(parts) != 4:
                        return ip
                    for p in parts:
                        if not p.isdigit():
                            return ip
                        n = int(p)
                        if n < 0 or n > 255:
                            return ip
                    return self.generate_fake_value(ip, "ip")
                except Exception:
                    return ip

            text_str = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", repl_ipv4, text_str)
            text_str = re.sub(
                r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b",
                lambda m: self.generate_fake_value(m.group(0), "ip6"),
                text_str,
            )

            # Session IDs in query strings
            text_str = re.sub(
                r"(?i)\b((?:session|sid|sessionid|jsessionid)=)([a-zA-Z0-9]{8,})(?=&|\s|$)",
                lambda m: m.group(1) + self.generate_fake_value(m.group(2), "session"),
                text_str,
            )

            # PEM blocks
            def repl_pem(m):
                try:
                    block = m.group(0)
                    # Do NOT store the raw key material in redaction_map; only store a fingerprint label.
                    fp = "pem_fingerprint_" + self.hash_token(block)
                    return self.generate_fake_value(fp, "pem")
                except Exception:
                    return self.generate_fake_value("pem_fingerprint_error", "pem")

            text_str = re.sub(
                r"-----BEGIN [^-]+-----[\s\S]{0,20000}?-----END [^-]+-----",
                repl_pem,
                text_str,
            )

        except Exception as e:
            print("Error during text sanitization: " + str(e))
        return text_str
