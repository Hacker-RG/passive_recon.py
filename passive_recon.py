# -*- coding: utf-8 -*-
"""
Passive Recon - Burp Suite Extension (Legacy API / Jython)
Load: Extensions -> Add -> Python -> Select this file
"""

from burp import IBurpExtender, IHttpListener, ITab
from javax.swing import (
    JPanel, JTable, JScrollPane, JTextField, JButton, JLabel,
    JCheckBox, JComboBox, JSplitPane, JTextArea, JOptionPane,
    JFileChooser, SwingUtilities, SwingConstants, Timer, Box,
    JPopupMenu, JMenuItem, ListSelectionModel
)
from javax.swing.table import AbstractTableModel
from java.awt import BorderLayout, FlowLayout, Font, Toolkit
from java.awt.datatransfer import StringSelection
from java.awt.event import MouseAdapter, ActionListener
from java.io import BufferedWriter, FileWriter, File
from java.lang import Runnable

import re
import time
import threading


# ====================================================================
#  REGEX PATTERNS
# ====================================================================

PATTERNS = []

def _add(finding_type, sub_type, regex, group=0, case_sensitive=True):
    flags = re.MULTILINE
    if not case_sensitive:
        flags = flags | re.IGNORECASE
    PATTERNS.append((finding_type, sub_type, re.compile(regex, flags), group))

# -- SECRETS (case-sensitive) --

_add("Secret", "AWS Access Key",
     r'(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}')

_add("Secret", "AWS Secret Key",
     r'(?:aws_secret_access_key|aws_secret|secret_key)\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?',
     group=1, case_sensitive=False)

_add("Secret", "Generic API Key",
     r'(?:api[_\-]?key|apikey|api[_\-]?secret|app[_\-]?secret|client[_\-]?secret|secret[_\-]?key|access[_\-]?token)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{20,64})["\']?',
     group=1, case_sensitive=False)

_add("Secret", "Stripe Key",
     r'(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{20,100}')

_add("Secret", "Google API Key",
     r'AIza[0-9A-Za-z_\-]{35}')

_add("Secret", "Google OAuth Secret",
     r'GOCSPX-[A-Za-z0-9_\-]{28}')

_add("Secret", "GitHub Token",
     r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}')

_add("Secret", "Slack Token",
     r'xox[bprsao]-[0-9]{10,13}-[A-Za-z0-9\-]{20,100}')

_add("Secret", "Slack Webhook",
     r'https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}')

_add("Secret", "Twilio Key",
     r'(?:AC[a-f0-9]{32}|SK[a-f0-9]{32})')

_add("Secret", "Mailgun Key",
     r'key-[0-9a-zA-Z]{32}')

_add("Secret", "SendGrid Key",
     r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}')

_add("Secret", "Heroku API Key",
     r'heroku[a-z0-9_ .\-]*[=:]\s*["\']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})["\']?',
     group=1, case_sensitive=False)

_add("Secret", "JWT",
     r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+')

_add("Secret", "Bearer Token",
     r'Bearer\s+([A-Za-z0-9_\-\.~+/]+=*)',
     group=1, case_sensitive=False)

_add("Secret", "Basic Auth",
     r'Basic\s+([A-Za-z0-9+/]{16,}={0,2})',
     group=1, case_sensitive=False)

_add("Secret", "Private Key",
     r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----')

_add("Secret", "Bcrypt Hash",
     r'\$2[aby]\$\d{1,2}\$[A-Za-z0-9./]{53}')

_add("Secret", "SHA Crypt Hash",
     r'\$(?:5|6)\$(?:rounds=\d+\$)?[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{43,86}')

_add("Secret", "DB Connection String",
     r'(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|mssql)://[^\s"\'<>]{10,200}',
     case_sensitive=False)

# -- ENDPOINTS --

_add("Endpoint", "Absolute URL",
     r'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{8,500}')

_add("Endpoint", "API Path",
     r'["\'\`](/(?:api|graphql|rest|v[0-9])[A-Za-z0-9/_\-.*{}]{2,200})["\'\`]',
     group=1)

_add("Endpoint", "Relative Path",
     r'["\'\`](/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-.{}]+){1,15})["\'\`]',
     group=1)

_add("Endpoint", "GraphQL Endpoint",
     r'(?:https?://[^\s"\'<>]*/)?graphql(?:/[A-Za-z0-9_\-]*)?',
     case_sensitive=False)

_add("Endpoint", "Source Map",
     r'//[#@]\s*sourceMappingURL=([^\s]+\.map)',
     group=1)

# -- PARAMETERS --

_add("Parameter", "Query Param",
     r'[?&]([A-Za-z0-9_\-.]{1,80})=([^&#\s]{0,500})')

_add("Parameter", "JSON Key",
     r'"([a-zA-Z_][a-zA-Z0-9_]{1,60})"\s*:',
     group=1)

_add("Parameter", "Form Field",
     r'<input[^>]+name\s*=\s*["\']([A-Za-z0-9_\-]{1,80})["\']',
     group=1, case_sensitive=False)

_add("Parameter", "Custom Header",
     r'^(X-[A-Za-z0-9\-]{2,60}):\s*(.+)$',
     case_sensitive=False)


# ====================================================================
#  EXTRACTION ENGINE
# ====================================================================

MAX_SCAN_LENGTH = 2000000
MAX_MATCHES_PER_PATTERN = 500
MAX_VALUE_LENGTH = 1024


def extract(text, source_url):
    if not text:
        return []
    if len(text) > MAX_SCAN_LENGTH:
        text = text[:MAX_SCAN_LENGTH]

    results = []
    for finding_type, sub_type, pattern, group in PATTERNS:
        count = 0
        for m in pattern.finditer(text):
            if count >= MAX_MATCHES_PER_PATTERN:
                break
            count += 1
            try:
                value = m.group(group) if group > 0 else m.group()
            except IndexError:
                value = m.group()
            if value and value.strip():
                v = value.strip()
                if len(v) > MAX_VALUE_LENGTH:
                    v = v[:MAX_VALUE_LENGTH] + "..."
                results.append((finding_type, sub_type, v, source_url,
                                time.strftime("%Y-%m-%d %H:%M:%S")))
    return results


def extract_all(url, req_str, resp_str):
    findings = []
    for text in [url, req_str, resp_str]:
        if text:
            findings.extend(extract(text, url or "unknown"))
    return findings


# ====================================================================
#  FINDINGS STORE
# ====================================================================

MAX_FINDINGS = 100000


class FindingsStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._findings = []
        self._seen = set()
        self.listener = None

    def _dedup_key(self, finding):
        ftype, sub, value = finding[0], finding[1], finding[2]
        norm = value if ftype == "Secret" else value.lower()
        return ftype + "|" + sub + "|" + norm

    def add(self, finding):
        key = self._dedup_key(finding)
        with self._lock:
            if key in self._seen:
                return False
            if len(self._findings) >= MAX_FINDINGS:
                return False
            self._seen.add(key)
            self._findings.append(finding)
            idx = len(self._findings) - 1

        if self.listener:
            self.listener.on_finding_added(idx, finding)
        return True

    def add_batch(self, findings):
        for f in findings:
            self.add(f)

    def get(self, index):
        with self._lock:
            return self._findings[index]

    def size(self):
        with self._lock:
            return len(self._findings)

    def snapshot(self):
        with self._lock:
            return list(self._findings)

    def clear(self):
        with self._lock:
            self._findings = []
            self._seen = set()
        if self.listener:
            self.listener.on_cleared()


# ====================================================================
#  TABLE MODEL
# ====================================================================

COLUMNS = ["Type", "Sub-Type", "Value", "Source URL", "Timestamp"]


class FindingsTableModel(AbstractTableModel):
    def __init__(self, store):
        AbstractTableModel.__init__(self)
        self._store = store
        self._filter_fn = None
        self._filtered = None
        store.listener = self

    def on_finding_added(self, index, finding):
        model = self

        class UpdateRow(Runnable):
            def run(self_inner):
                if model._filter_fn is None:
                    model.fireTableRowsInserted(index, index)
                elif model._filter_fn(finding):
                    model._filtered.append(finding)
                    idx = len(model._filtered) - 1
                    model.fireTableRowsInserted(idx, idx)

        SwingUtilities.invokeLater(UpdateRow())

    def on_cleared(self):
        model = self

        class ClearTable(Runnable):
            def run(self_inner):
                if model._filtered is not None:
                    model._filtered = []
                model.fireTableDataChanged()

        SwingUtilities.invokeLater(ClearTable())

    def apply_filter(self, predicate):
        self._filter_fn = predicate
        if predicate is None:
            self._filtered = None
        else:
            self._filtered = [f for f in self._store.snapshot() if predicate(f)]
        self.fireTableDataChanged()

    def clear_filter(self):
        self.apply_filter(None)

    def getRowCount(self):
        if self._filtered is not None:
            return len(self._filtered)
        return self._store.size()

    def getColumnCount(self):
        return len(COLUMNS)

    def getColumnName(self, col):
        return COLUMNS[col]

    def getValueAt(self, row, col):
        try:
            if self._filtered is not None:
                f = self._filtered[row]
            else:
                f = self._store.get(row)
        except (IndexError, Exception):
            return ""
        return f[col]

    def getColumnClass(self, col):
        from java.lang import String
        return String

    def get_finding_at(self, row):
        try:
            if self._filtered is not None:
                return self._filtered[row]
            else:
                return self._store.get(row)
        except (IndexError, Exception):
            return None


# ====================================================================
#  UI PANEL
# ====================================================================

class ReconPanel(JPanel):
    def __init__(self, store, scope_state):
        JPanel.__init__(self, BorderLayout(0, 4))
        self._store = store
        self._scope_state = scope_state
        self._table_model = FindingsTableModel(store)
        self._build_ui()

    def _build_ui(self):
        toolbar = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))

        self._scope_toggle = JCheckBox("In-Scope Only", self._scope_state["enabled"])

        def toggle_scope(event):
            self._scope_state["enabled"] = self._scope_toggle.isSelected()

        self._scope_toggle.addActionListener(toggle_scope)
        toolbar.add(self._scope_toggle)

        toolbar.add(JLabel(" | "))
        toolbar.add(JLabel("Type:"))
        self._type_combo = JComboBox(["All", "Secret", "Endpoint", "Parameter"])
        self._type_combo.addActionListener(lambda e: self._rebuild_filter())
        toolbar.add(self._type_combo)

        toolbar.add(JLabel("Search:"))
        self._search_field = JTextField(25)
        self._search_field.addActionListener(lambda e: self._rebuild_filter())
        toolbar.add(self._search_field)

        filter_btn = JButton("Filter")
        filter_btn.addActionListener(lambda e: self._rebuild_filter())
        toolbar.add(filter_btn)

        reset_btn = JButton("Reset")
        reset_btn.addActionListener(lambda e: self._reset_filter())
        toolbar.add(reset_btn)

        toolbar.add(JLabel(" | "))

        export_btn = JButton("Export CSV")
        export_btn.addActionListener(lambda e: self._export_csv())
        toolbar.add(export_btn)

        clear_btn = JButton("Clear All")
        clear_btn.addActionListener(lambda e: self._clear_all())
        toolbar.add(clear_btn)

        toolbar.add(Box.createHorizontalStrut(20))
        self._count_label = JLabel("Findings: 0")
        self._count_label.setFont(Font(Font.SANS_SERIF, Font.BOLD, 12))
        toolbar.add(self._count_label)

        self.add(toolbar, BorderLayout.NORTH)

        # Table
        self._table = JTable(self._table_model)
        self._table.setAutoCreateRowSorter(True)
        self._table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._table.setFillsViewportHeight(True)
        self._table.setFont(Font(Font.MONOSPACED, Font.PLAIN, 12))

        col_model = self._table.getColumnModel()
        for i, w in enumerate([80, 130, 450, 300, 140]):
            col_model.getColumn(i).setPreferredWidth(w)

        self._table.getSelectionModel().addListSelectionListener(
            lambda e: self._on_select(e))

        # Context menu
        popup = JPopupMenu()
        copy_val = JMenuItem("Copy Value")
        copy_val.addActionListener(lambda e: self._copy_col(2))
        popup.add(copy_val)
        copy_url = JMenuItem("Copy Source URL")
        copy_url.addActionListener(lambda e: self._copy_col(3))
        popup.add(copy_url)

        panel = self

        class PopupListener(MouseAdapter):
            def mousePressed(self_inner, e):
                self_inner._show(e)

            def mouseReleased(self_inner, e):
                self_inner._show(e)

            def _show(self_inner, e):
                if e.isPopupTrigger():
                    row = panel._table.rowAtPoint(e.getPoint())
                    if row >= 0:
                        panel._table.setRowSelectionInterval(row, row)
                    popup.show(e.getComponent(), e.getX(), e.getY())

        self._table.addMouseListener(PopupListener())

        # Detail pane
        self._detail = JTextArea(5, 80)
        self._detail.setEditable(False)
        self._detail.setFont(Font(Font.MONOSPACED, Font.PLAIN, 12))
        self._detail.setLineWrap(True)
        self._detail.setWrapStyleWord(True)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT,
                           JScrollPane(self._table),
                           JScrollPane(self._detail))
        split.setResizeWeight(0.75)
        split.setDividerLocation(400)
        self.add(split, BorderLayout.CENTER)

        # Count timer
        panel_ref = self

        class CountTimer(ActionListener):
            def actionPerformed(self_inner, e):
                panel_ref._update_count()

        timer = Timer(1000, CountTimer())
        timer.setRepeats(True)
        timer.start()

    def _on_select(self, e):
        if e.getValueIsAdjusting():
            return
        row = self._table.getSelectedRow()
        if row < 0:
            return
        model_row = self._table.convertRowIndexToModel(row)
        f = self._table_model.get_finding_at(model_row)
        if f:
            self._detail.setText(
                "=== Finding Detail ===\n"
                "Type:       " + str(f[0]) + "\n"
                "Sub-Type:   " + str(f[1]) + "\n"
                "Source URL:  " + str(f[3]) + "\n"
                "Timestamp:  " + str(f[4]) + "\n\n"
                "Value:\n" + str(f[2])
            )
            self._detail.setCaretPosition(0)

    def _rebuild_filter(self):
        type_sel = str(self._type_combo.getSelectedItem())
        search = self._search_field.getText().strip().lower()
        has_type = type_sel != "All"
        has_search = len(search) > 0

        if not has_type and not has_search:
            self._table_model.clear_filter()
        else:
            def pred(f, _type=type_sel, _search=search, _ht=has_type, _hs=has_search):
                if _ht and f[0] != _type:
                    return False
                if _hs:
                    if (_search not in f[2].lower() and
                            _search not in f[3].lower() and
                            _search not in f[1].lower()):
                        return False
                return True

            self._table_model.apply_filter(pred)
        self._update_count()

    def _reset_filter(self):
        self._search_field.setText("")
        self._type_combo.setSelectedIndex(0)
        self._table_model.clear_filter()
        self._update_count()

    def _update_count(self):
        total = self._store.size()
        shown = self._table_model.getRowCount()
        self._count_label.setText("Findings: " + str(shown) + " / " + str(total) + " total")

    def _copy_col(self, col):
        row = self._table.getSelectedRow()
        if row < 0:
            return
        model_row = self._table.convertRowIndexToModel(row)
        val = self._table_model.getValueAt(model_row, col)
        if val:
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                StringSelection(str(val)), None)

    def _export_csv(self):
        chooser = JFileChooser()
        chooser.setSelectedFile(File("passive_recon_findings.csv"))
        if chooser.showSaveDialog(self) != JFileChooser.APPROVE_OPTION:
            return
        path = chooser.getSelectedFile()
        data = self._store.snapshot()
        try:
            w = BufferedWriter(FileWriter(path))
            w.write("Type,SubType,Value,SourceURL,Timestamp")
            w.newLine()
            for f in data:
                line = ",".join([self._esc(str(x)) for x in f])
                w.write(line)
                w.newLine()
            w.close()
            JOptionPane.showMessageDialog(self,
                                          "Exported " + str(len(data)) + " findings to:\n" + path.getAbsolutePath(),
                                          "Export Complete", JOptionPane.INFORMATION_MESSAGE)
        except Exception as ex:
            JOptionPane.showMessageDialog(self,
                                          "Export failed: " + str(ex),
                                          "Error", JOptionPane.ERROR_MESSAGE)

    def _esc(self, s):
        return '"' + s.replace('"', '""') + '"'

    def _clear_all(self):
        choice = JOptionPane.showConfirmDialog(self,
                                               "Clear all findings?", "Confirm", JOptionPane.YES_NO_OPTION)
        if choice == JOptionPane.YES_OPTION:
            self._store.clear()
            self._update_count()


# ====================================================================
#  MAIN EXTENSION - Legacy IBurpExtender API
# ====================================================================

class BurpExtender(IBurpExtender, IHttpListener, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Passive Recon")

        # Shared state
        self._store = FindingsStore()
        self._scope_state = {"enabled": False}

        # Worker thread pool (simple threading approach for Jython)
        self._lock = threading.Lock()

        # Register HTTP listener
        callbacks.registerHttpListener(self)

        # Build UI on EDT
        ext = self

        class BuildUI(Runnable):
            def run(self_inner):
                ext._panel = ReconPanel(ext._store, ext._scope_state)
                ext._callbacks.addSuiteTab(ext)

        SwingUtilities.invokeLater(BuildUI())

        callbacks.printOutput(
            "\n"
            "======================================================\n"
            "   Passive Recon v1.0.0 Loaded Successfully\n"
            "   Listening: All HTTP traffic\n"
            "   Max findings: " + str(MAX_FINDINGS) + "\n"
            "   Tab: 'Passive Recon' in toolbar\n"
            "======================================================\n"
        )

    # -- ITab --

    def getTabCaption(self):
        return "Passive Recon"

    def getUiComponent(self):
        return self._panel

    # -- IHttpListener --

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # Only process responses (we get both request and response from messageInfo)
        if messageIsRequest:
            return

        # Tool filter: Proxy=4, Repeater=64, Intruder=32, Scanner=16
        TOOL_PROXY = 4
        TOOL_REPEATER = 64
        TOOL_INTRUDER = 32
        allowed = (TOOL_PROXY, TOOL_REPEATER, TOOL_INTRUDER)
        if toolFlag not in allowed:
            # Also check using bitwise for combined flags
            if not (toolFlag & (TOOL_PROXY | TOOL_REPEATER | TOOL_INTRUDER)):
                return

        # Get URL
        try:
            http_service = messageInfo.getHttpService()
            request_info = self._helpers.analyzeRequest(messageInfo)
            url = str(request_info.getUrl())
        except Exception:
            return

        # Scope check
        if self._scope_state.get("enabled", False):
            try:
                if not self._callbacks.isInScope(request_info.getUrl()):
                    return
            except Exception:
                return

        # Get request and response as strings
        try:
            req_bytes = messageInfo.getRequest()
            req_str = self._helpers.bytesToString(req_bytes) if req_bytes else ""
        except Exception:
            req_str = ""

        try:
            resp_bytes = messageInfo.getResponse()
            resp_str = self._helpers.bytesToString(resp_bytes) if resp_bytes else ""
        except Exception:
            resp_str = ""

        # Async analysis
        store = self._store
        callbacks = self._callbacks
        source_url = url

        def analyze():
            try:
                findings = extract_all(source_url, req_str, resp_str)
                store.add_batch(findings)
            except Exception as e:
                try:
                    callbacks.printError("PassiveRecon error: " + str(e))
                except Exception:
                    pass

        t = threading.Thread(target=analyze)
        t.daemon = True
        t.start()
