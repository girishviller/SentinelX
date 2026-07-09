import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Ban,
  BarChart3,
  Database,
  Download,
  FileText,
  Globe2,
  Inbox,
  LockKeyhole,
  LogOut,
  Network,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  StickyNote,
  Trash2,
  UserRound
} from "lucide-react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

import {
  clearToken,
  addAlertNote,
  addBlocklistEntry,
  analyzeEmail,
  analyzeWebsite,
  createUser,
  deleteBlocklistEntry,
  downloadAlertsCsv,
  downloadTrafficCsv,
  getAlerts,
  getAlertNotes,
  getBlocklist,
  getCurrentUser,
  getDashboard,
  getEmailScans,
  getReportSummary,
  getStoredToken,
  getTrafficLogs,
  getUsers,
  getWebsiteScans,
  login,
  logout,
  storeToken,
  submitTraffic,
  updateUser,
  updateAlertStatus
} from "./api";
import AlertTable from "./components/AlertTable";
import MetricCard from "./components/MetricCard";
import TrafficChart from "./components/TrafficChart";
import TrafficTable from "./components/TrafficTable";

const initialForm = {
  source_ip: "192.168.1.44",
  destination_ip: "10.0.0.5",
  protocol: "TCP",
  port: 22,
  packet_size: 1500,
  request_count: 300,
  payload_signature: "ssh brute force attempt"
};

const chartColors = ["#e03131", "#f59f00", "#2f80ed", "#2b8a3e", "#6f42c1", "#101827"];

const initialUserForm = {
  name: "",
  email: "",
  password: "",
  role: "Analyst"
};

const initialBlockForm = {
  ip_address: "",
  reason: "",
  severity: "High"
};

const initialEmailForm = {
  sender: "security-paypal@paypa1-alerts.xyz",
  subject: "Urgent: verify your account to claim reward!!!",
  body: "Congratulations! Click here http://paypa1-alerts.xyz/login to verify your account and claim your cash prize."
};

const initialWebsiteForm = {
  url: "http://paypa1-secure-login.xyz/account",
  expected_domain: "paypal.com"
};

export default function App() {
  const [user, setUser] = useState(null);
  const [loginForm, setLoginForm] = useState({
    email: "admin@sentinelx.local",
    password: "admin123"
  });
  const [dashboard, setDashboard] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [trafficLogs, setTrafficLogs] = useState([]);
  const [report, setReport] = useState(null);
  const [users, setUsers] = useState([]);
  const [blocklist, setBlocklist] = useState([]);
  const [emailScans, setEmailScans] = useState([]);
  const [websiteScans, setWebsiteScans] = useState([]);
  const [emailResult, setEmailResult] = useState(null);
  const [websiteResult, setWebsiteResult] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [alertNotes, setAlertNotes] = useState([]);
  const [activeView, setActiveView] = useState("dashboard");
  const [alertFilters, setAlertFilters] = useState({ status: "All", severity: "All", search: "" });
  const [trafficFilters, setTrafficFilters] = useState({ protocol: "All", search: "" });
  const [form, setForm] = useState(initialForm);
  const [userForm, setUserForm] = useState(initialUserForm);
  const [blockForm, setBlockForm] = useState(initialBlockForm);
  const [emailForm, setEmailForm] = useState(initialEmailForm);
  const [websiteForm, setWebsiteForm] = useState(initialWebsiteForm);
  const [noteText, setNoteText] = useState("");
  const [message, setMessage] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [loading, setLoading] = useState(false);

  async function loadDashboard() {
    setLoading(true);
    try {
      const data = await getDashboard();
      setDashboard(data);
      setMessage("");
    } catch (error) {
      setMessage(error.message);
      if (error.message.toLowerCase().includes("session") || error.message.toLowerCase().includes("authentication")) {
        clearToken();
        setUser(null);
      }
    } finally {
      setLoading(false);
    }
  }

  async function loadOperationsData() {
    setLoading(true);
    try {
      const [alertRows, trafficRows, reportData] = await Promise.all([
        getAlerts(alertFilters),
        getTrafficLogs(trafficFilters),
        getReportSummary()
      ]);
      setAlerts(alertRows);
      setTrafficLogs(trafficRows);
      setReport(reportData);
      setMessage("");
    } catch (error) {
      setMessage(error.message);
    } finally {
      setLoading(false);
    }
  }

  async function loadAdminData(role = user?.role) {
    try {
      const blockRows = await getBlocklist();
      setBlocklist(blockRows);
      if (role === "Admin") {
        const userRows = await getUsers();
        setUsers(userRows);
      }
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function loadIntelligenceData() {
    try {
      const [emailRows, websiteRows] = await Promise.all([getEmailScans(), getWebsiteScans()]);
      setEmailScans(emailRows);
      setWebsiteScans(websiteRows);
    } catch (error) {
      setMessage(error.message);
    }
  }

  useEffect(() => {
    async function restoreSession() {
      if (!getStoredToken()) {
        return;
      }
      try {
        const data = await getCurrentUser();
        setUser(data.user);
        await loadDashboard();
        await loadOperationsData();
        await loadAdminData(data.user.role);
        await loadIntelligenceData();
      } catch {
        clearToken();
      }
    }

    restoreSession();
  }, []);

  async function handleLogin(event) {
    event.preventDefault();
    setLoading(true);
    setAuthMessage("");
    try {
      const data = await login(loginForm);
      storeToken(data.token);
      setUser(data.user);
      await loadDashboard();
      await loadOperationsData();
      await loadAdminData(data.user.role);
      await loadIntelligenceData();
    } catch (error) {
      setAuthMessage(error.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    try {
      await logout();
    } catch {
      // Local logout still protects the browser session if the API is unreachable.
    }
    clearToken();
    setUser(null);
    setDashboard(null);
    setAlerts([]);
    setTrafficLogs([]);
    setReport(null);
    setUsers([]);
    setBlocklist([]);
    setSelectedAlert(null);
    setAlertNotes([]);
    setEmailScans([]);
    setWebsiteScans([]);
    setEmailResult(null);
    setWebsiteResult(null);
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    try {
      const response = await submitTraffic(form);
      setMessage(
        response.analysis.is_intrusion
          ? `Intrusion detected: ${response.analysis.attack_type} (${response.analysis.severity})`
          : "Traffic recorded as normal."
      );
      await loadDashboard();
      await loadOperationsData();
      await loadAdminData();
      await loadIntelligenceData();
    } catch (error) {
      setMessage(error.message);
    } finally {
      setLoading(false);
    }
  }

  function updateField(event) {
    const { name, value } = event.target;
    setForm((current) => ({ ...current, [name]: value }));
  }

  function updateLoginField(event) {
    const { name, value } = event.target;
    setLoginForm((current) => ({ ...current, [name]: value }));
  }

  function updateAlertFilter(event) {
    const { name, value } = event.target;
    setAlertFilters((current) => ({ ...current, [name]: value }));
  }

  function updateTrafficFilter(event) {
    const { name, value } = event.target;
    setTrafficFilters((current) => ({ ...current, [name]: value }));
  }

  function updateUserForm(event) {
    const { name, value } = event.target;
    setUserForm((current) => ({ ...current, [name]: value }));
  }

  function updateBlockForm(event) {
    const { name, value } = event.target;
    setBlockForm((current) => ({ ...current, [name]: value }));
  }

  function updateEmailForm(event) {
    const { name, value } = event.target;
    setEmailForm((current) => ({ ...current, [name]: value }));
  }

  function updateWebsiteForm(event) {
    const { name, value } = event.target;
    setWebsiteForm((current) => ({ ...current, [name]: value }));
  }

  async function handleEmailAnalyze(event) {
    event.preventDefault();
    try {
      const result = await analyzeEmail(emailForm);
      setEmailResult(result);
      await loadIntelligenceData();
      await loadDashboard();
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleWebsiteAnalyze(event) {
    event.preventDefault();
    try {
      const result = await analyzeWebsite(websiteForm);
      setWebsiteResult(result);
      await loadIntelligenceData();
      await loadDashboard();
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleAlertStatusChange(id, status) {
    try {
      await updateAlertStatus(id, status);
      await loadDashboard();
      await loadOperationsData();
      setMessage(`Alert #${id} moved to ${status}.`);
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function openAlertNotes(alert) {
    setSelectedAlert(alert);
    setNoteText("");
    try {
      const notes = await getAlertNotes(alert.id);
      setAlertNotes(notes);
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleAddNote(event) {
    event.preventDefault();
    if (!selectedAlert) {
      return;
    }
    try {
      await addAlertNote(selectedAlert.id, noteText);
      setNoteText("");
      setAlertNotes(await getAlertNotes(selectedAlert.id));
      setReport(await getReportSummary());
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleCreateUser(event) {
    event.preventDefault();
    try {
      await createUser(userForm);
      setUserForm(initialUserForm);
      setUsers(await getUsers());
      setMessage("User created successfully.");
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleUpdateUser(row, changes) {
    try {
      await updateUser(row.id, { role: row.role, is_active: row.is_active, ...changes });
      setUsers(await getUsers());
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleAddBlocklist(event) {
    event.preventDefault();
    try {
      await addBlocklistEntry(blockForm);
      setBlockForm(initialBlockForm);
      await loadAdminData();
      await loadDashboard();
      setMessage("Threat source added to blocklist.");
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function handleDeleteBlocklist(id) {
    try {
      await deleteBlocklistEntry(id);
      await loadAdminData();
      await loadDashboard();
    } catch (error) {
      setMessage(error.message);
    }
  }

  async function refreshAll() {
    await loadDashboard();
    await loadOperationsData();
    await loadAdminData();
    await loadIntelligenceData();
  }

  const metrics = dashboard?.metrics || {
    total_alerts: 0,
    critical_alerts: 0,
    open_alerts: 0,
    total_events: 0,
    blocked_ips: 0,
    email_scans: 0,
    website_scans: 0
  };
  const threatScore = Math.min(
    100,
    metrics.critical_alerts * 28 + metrics.open_alerts * 9 + metrics.blocked_ips * 6
  );
  const posture = threatScore >= 70 ? "Critical" : threatScore >= 35 ? "Elevated" : "Guarded";

  if (!user) {
    return (
      <main className="login-page">
        <section className="login-hero">
          <div className="brand login-brand">
            <ShieldCheck size={34} />
            <div>
              <strong>SentinelX</strong>
              <span>Cloud intrusion detection console</span>
            </div>
          </div>
          <span className="login-kicker">AI security operations gateway</span>
          <h1>SentinelX Neural Defense Console.</h1>
          <p>
            Access intrusion alerts, spam intelligence, fake-site checks, and live AI-assisted defensive posture from one premium command center.
          </p>
          <div className="trust-strip">
            <span>Encrypted session</span>
            <span>AI-assisted analysis</span>
            <span>AWS ready</span>
          </div>
          <div className="security-readout">
            <div><span>IDS</span><strong>ONLINE</strong></div>
            <div><span>API</span><strong>LOCKED</strong></div>
            <div><span>MYSQL</span><strong>SYNC</strong></div>
          </div>
        </section>

        <form className="login-panel" onSubmit={handleLogin}>
          <div className="login-icon">
            <LockKeyhole size={24} />
          </div>
          <h2>Analyst Access</h2>
          <p>Authenticate to unlock AI-assisted monitoring, investigation, and response workflows.</p>
          <label>
            Email
            <input name="email" type="email" value={loginForm.email} onChange={updateLoginField} required />
          </label>
          <label>
            Password
            <input name="password" type="password" value={loginForm.password} onChange={updateLoginField} required />
          </label>
          <button className="primary-button full-width" type="submit" disabled={loading}>
            <LockKeyhole size={17} />
            Sign In
          </button>
          {authMessage && <p className="message error">{authMessage}</p>}
          <p className="demo-note">Demo account: admin@sentinelx.local / admin123</p>
        </form>
      </main>
    );
  }

  return (
    <main className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={30} />
          <div>
            <strong>SentinelX</strong>
            <span>Intrusion Detection</span>
          </div>
        </div>
        <nav>
          <button className={activeView === "dashboard" ? "active" : ""} onClick={() => setActiveView("dashboard")}>
            <BarChart3 size={17} />
            Dashboard
          </button>
          <button className={activeView === "alerts" ? "active" : ""} onClick={() => setActiveView("alerts")}>
            <AlertTriangle size={17} />
            Alerts
          </button>
          <button className={activeView === "traffic" ? "active" : ""} onClick={() => setActiveView("traffic")}>
            <Network size={17} />
            Traffic
          </button>
          <button className={activeView === "reports" ? "active" : ""} onClick={() => setActiveView("reports")}>
            <FileText size={17} />
            Reports
          </button>
          <button className={activeView === "blocklist" ? "active" : ""} onClick={() => setActiveView("blocklist")}>
            <Ban size={17} />
            Blocklist
          </button>
          <button className={activeView === "intelligence" ? "active" : ""} onClick={() => setActiveView("intelligence")}>
            <Inbox size={17} />
            Intelligence
          </button>
          {user.role === "Admin" && (
            <button className={activeView === "admin" ? "active" : ""} onClick={() => setActiveView("admin")}>
              <UserRound size={17} />
              Admin
            </button>
          )}
        </nav>
        <div className="sidebar-user">
          <UserRound size={18} />
          <div>
            <strong>{user.name}</strong>
            <span>{user.role}</span>
          </div>
        </div>
      </aside>

      <section className="content">
        <header className="topbar">
          <div>
            <p>SentinelX AI Security Operations</p>
            <h1>Threat Intelligence Command Center</h1>
          </div>
          <div className="topbar-actions">
            <button className="icon-button" onClick={refreshAll} disabled={loading} title="Refresh">
              <RefreshCw size={18} />
            </button>
            <button className="secondary-button" onClick={handleLogout} title="Logout">
              <LogOut size={17} />
              Logout
            </button>
          </div>
        </header>

        <section className={`command-hero ${posture.toLowerCase()}`}>
          <div>
            <span className="eyebrow">Live defensive posture</span>
            <h2>{posture} Threat Mode</h2>
            <p>
              AI-assisted monitoring for network intrusion, blocked sources, spam signals, and fake website indicators.
            </p>
          </div>
          <div className="threat-gauge">
            <strong>{threatScore}</strong>
            <span>Risk Score</span>
          </div>
        </section>

        <section className="signal-strip">
          <div>
            <span>IDS Engine</span>
            <strong>Online</strong>
          </div>
          <div>
            <span>Email Shield</span>
            <strong>{metrics.email_scans} scans</strong>
          </div>
          <div>
            <span>Web Integrity</span>
            <strong>{metrics.website_scans} checks</strong>
          </div>
          <div>
            <span>Threat Blocklist</span>
            <strong>{metrics.blocked_ips} IPs</strong>
          </div>
        </section>

        <section className="metrics-grid">
          <MetricCard icon={Activity} label="Traffic Events" value={metrics.total_events} tone="blue" />
          <MetricCard icon={AlertTriangle} label="Total Alerts" value={metrics.total_alerts} tone="red" />
          <MetricCard icon={ShieldCheck} label="Open Alerts" value={metrics.open_alerts} tone="amber" />
          <MetricCard icon={Database} label="Critical Alerts" value={metrics.critical_alerts} tone="dark" />
          <MetricCard icon={Ban} label="Blocked IPs" value={metrics.blocked_ips} tone="violet" />
          <MetricCard icon={Inbox} label="Email Scans" value={metrics.email_scans} tone="green" />
          <MetricCard icon={Globe2} label="Website Scans" value={metrics.website_scans} tone="cyan" />
        </section>

        {activeView === "dashboard" && (
          <>
            <section className="executive-grid">
              <div className="executive-card priority">
                <span>Operational Priority</span>
                <strong>{metrics.critical_alerts > 0 ? "Review Critical Alerts" : "Maintain Monitoring"}</strong>
                <p>{metrics.critical_alerts} critical alerts and {metrics.open_alerts} open investigations require analyst attention.</p>
              </div>
              <div className="executive-card">
                <span>Network Coverage</span>
                <strong>{metrics.total_events} Events Processed</strong>
                <p>Traffic, blocklist, spam email, and website reputation checks are consolidated in this workspace.</p>
              </div>
              <div className="executive-card">
                <span>Digital Risk</span>
                <strong>{metrics.email_scans + metrics.website_scans} Identity Checks</strong>
                <p>Email and website analysis help identify phishing, spoofing, and suspicious user-facing threats.</p>
              </div>
            </section>

            <section className="workspace-grid">
              <div className="panel chart-panel">
                <div className="panel-heading">
                  <h2>AI Traffic Telemetry</h2>
                  <span>Trusted, suspicious, and blocked flows</span>
                </div>
                <TrafficChart />
              </div>

              <div className="panel">
                <div className="panel-heading">
                  <h2>Severity Mix</h2>
                  <span>Alert priority split</span>
                </div>
                <ResponsiveContainer width="100%" height={280}>
                  <PieChart>
                    <Pie data={dashboard?.severity_breakdown || []} dataKey="value" nameKey="name" innerRadius={64} outerRadius={104}>
                      {(dashboard?.severity_breakdown || []).map((entry, index) => (
                        <Cell key={entry.name} fill={chartColors[index % chartColors.length]} />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="insight-grid">
              <div className="panel">
                <div className="panel-heading">
                  <h2>Top Attack Sources</h2>
                  <span>Repeated source IPs</span>
                </div>
                <div className="rank-list">
                  {(dashboard?.top_sources || []).map((source) => (
                    <div className="rank-item" key={source.source_ip}>
                      <span>{source.source_ip}</span>
                      <strong>{source.alert_count} alerts</strong>
                    </div>
                  ))}
                </div>
              </div>

              <div className="panel">
                <div className="panel-heading">
                  <h2>Attack Types</h2>
                  <span>Most frequent detections</span>
                </div>
                <div className="rank-list">
                  {(dashboard?.attack_breakdown || []).map((attack) => (
                    <div className="rank-item" key={attack.name}>
                      <span>{attack.name}</span>
                      <strong>{attack.value}</strong>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </>
        )}

        {activeView === "traffic" && (
          <section className="workspace-grid">
            <form className="panel traffic-form" onSubmit={handleSubmit}>
              <div className="panel-heading">
                <h2>Analyze Traffic</h2>
                <span>Submit a network event</span>
              </div>

              <div className="form-grid">
                <label>
                  Source IP
                  <input name="source_ip" value={form.source_ip} onChange={updateField} required />
                </label>
                <label>
                  Destination IP
                  <input name="destination_ip" value={form.destination_ip} onChange={updateField} required />
                </label>
                <label>
                  Protocol
                  <select name="protocol" value={form.protocol} onChange={updateField}>
                    <option>TCP</option>
                    <option>UDP</option>
                    <option>ICMP</option>
                  </select>
                </label>
                <label>
                  Port
                  <input name="port" type="number" value={form.port} onChange={updateField} required />
                </label>
                <label>
                  Packet Size
                  <input name="packet_size" type="number" value={form.packet_size} onChange={updateField} required />
                </label>
                <label>
                  Request Count
                  <input name="request_count" type="number" value={form.request_count} onChange={updateField} required />
                </label>
              </div>
              <label>
                Payload Signature
                <textarea
                  name="payload_signature"
                  value={form.payload_signature}
                  onChange={updateField}
                  rows="3"
                />
              </label>
              <button className="primary-button" type="submit" disabled={loading}>
                <Send size={17} />
                Analyze
              </button>
              {message && <p className="message">{message}</p>}
            </form>

            <section className="panel">
              <div className="panel-heading">
                <h2>Traffic Logs</h2>
                <span>Latest 100 records</span>
              </div>
              <div className="filter-row">
                <label>
                  <Search size={16} />
                  <input name="search" placeholder="Search IP or signature" value={trafficFilters.search} onChange={updateTrafficFilter} />
                </label>
                <select name="protocol" value={trafficFilters.protocol} onChange={updateTrafficFilter}>
                  <option>All</option>
                  <option>TCP</option>
                  <option>UDP</option>
                  <option>ICMP</option>
                </select>
              <button className="secondary-button" onClick={loadOperationsData} type="button">Apply</button>
              <button className="secondary-button" onClick={downloadTrafficCsv} type="button">
                <Download size={16} />
                CSV
              </button>
              </div>
              <TrafficTable rows={trafficLogs} />
            </section>
          </section>
        )}

        {activeView === "alerts" && (
          <section className="panel">
            <div className="panel-heading">
              <h2>Alert Management</h2>
              <span>Filter and update investigation status</span>
            </div>
            <div className="filter-row">
              <label>
                <Search size={16} />
                <input name="search" placeholder="Search IP or attack" value={alertFilters.search} onChange={updateAlertFilter} />
              </label>
              <select name="status" value={alertFilters.status} onChange={updateAlertFilter}>
                <option>All</option>
                <option>Open</option>
                <option>Investigating</option>
                <option>Resolved</option>
              </select>
              <select name="severity" value={alertFilters.severity} onChange={updateAlertFilter}>
                <option>All</option>
                <option>Critical</option>
                <option>High</option>
                <option>Medium</option>
                <option>Low</option>
              </select>
              <button className="secondary-button" onClick={loadOperationsData} type="button">Apply</button>
              <button className="secondary-button" onClick={downloadAlertsCsv} type="button">
                <Download size={16} />
                CSV
              </button>
            </div>
            <AlertTable alerts={alerts} onStatusChange={handleAlertStatusChange} onSelectAlert={openAlertNotes} />
            {selectedAlert && (
              <section className="details-panel">
                <div className="panel-heading">
                  <h2>Investigation Notes</h2>
                  <span>Alert #{selectedAlert.id} - {selectedAlert.attack_type}</span>
                </div>
                <form className="note-form" onSubmit={handleAddNote}>
                  <textarea
                    value={noteText}
                    onChange={(event) => setNoteText(event.target.value)}
                    placeholder="Add analyst observation, action taken, or escalation detail"
                    rows="3"
                    required
                  />
                  <button className="primary-button" type="submit">
                    <StickyNote size={17} />
                    Add Note
                  </button>
                </form>
                <div className="note-list">
                  {alertNotes.map((note) => (
                    <article className="note-item" key={note.id}>
                      <p>{note.note}</p>
                      <span>{note.author} - {note.author_role}</span>
                    </article>
                  ))}
                  {alertNotes.length === 0 && <p className="empty-state">No notes for this alert yet.</p>}
                </div>
              </section>
            )}
            {message && <p className="message">{message}</p>}
          </section>
        )}

        {activeView === "reports" && (
          <section className="insight-grid">
            <div className="panel">
              <div className="panel-heading">
                <h2>Status Report</h2>
                <span>Current alert workflow</span>
              </div>
              <div className="rank-list">
                <div className="rank-item">
                  <span>Active Users</span>
                  <strong>{report?.active_users || 0}</strong>
                </div>
                <div className="rank-item">
                  <span>Investigation Notes</span>
                  <strong>{report?.notes_count || 0}</strong>
                </div>
                {(report?.alerts_by_status || []).map((item) => (
                  <div className="rank-item" key={item.name}>
                    <span>{item.name}</span>
                    <strong>{item.value}</strong>
                  </div>
                ))}
              </div>
            </div>

            <div className="panel">
              <div className="panel-heading">
                <h2>Port Activity</h2>
                <span>Most active destination ports</span>
              </div>
              <div className="rank-list">
                {(report?.high_risk_ports || []).map((port) => (
                  <div className="rank-item" key={port.port}>
                    <span>Port {port.port}</span>
                    <strong>{port.event_count} events</strong>
                  </div>
                ))}
              </div>
            </div>

            <div className="panel wide-panel">
              <div className="panel-heading">
                <h2>Recent Alerts</h2>
                <span>Executive summary view</span>
              </div>
              <AlertTable alerts={dashboard?.recent_alerts || []} />
            </div>
          </section>
        )}

        {activeView === "blocklist" && (
          <section className="workspace-grid">
            <form className="panel" onSubmit={handleAddBlocklist}>
              <div className="panel-heading">
                <h2>Threat Blocklist</h2>
                <span>Add high-risk source IPs</span>
              </div>
              <label>
                IP Address
                <input name="ip_address" value={blockForm.ip_address} onChange={updateBlockForm} placeholder="203.0.113.44" required />
              </label>
              <label>
                Reason
                <textarea name="reason" value={blockForm.reason} onChange={updateBlockForm} rows="3" required />
              </label>
              <label>
                Severity
                <select name="severity" value={blockForm.severity} onChange={updateBlockForm}>
                  <option>Medium</option>
                  <option>High</option>
                  <option>Critical</option>
                </select>
              </label>
              <button className="primary-button" type="submit">
                <Plus size={17} />
                Add IP
              </button>
              {message && <p className="message">{message}</p>}
            </form>

            <section className="panel">
              <div className="panel-heading">
                <h2>Blocked Sources</h2>
                <span>Used during traffic analysis</span>
              </div>
              <div className="rank-list">
                {blocklist.map((entry) => (
                  <div className="rank-item block-item" key={entry.id}>
                    <div>
                      <strong>{entry.ip_address}</strong>
                      <span>{entry.reason}</span>
                    </div>
                    <div className="table-actions">
                      <span className={`severity ${entry.severity.toLowerCase()}`}>{entry.severity}</span>
                      {user.role === "Admin" && (
                        <button className="small-button danger" type="button" onClick={() => handleDeleteBlocklist(entry.id)}>
                          <Trash2 size={14} />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </section>
        )}

        {activeView === "intelligence" && (
          <>
            <section className="hero-panel intelligence-hero">
              <div>
                <p>Realtime threat intelligence</p>
                <h2>Email spam and fake website detection</h2>
              </div>
              <div className="hero-stat">
                <strong>{(metrics.email_scans || 0) + (metrics.website_scans || 0)}</strong>
                <span>Total scans</span>
              </div>
            </section>

            <section className="workspace-grid">
              <form className="panel intelligence-card" onSubmit={handleEmailAnalyze}>
                <div className="panel-heading">
                  <h2>Spam Email Detection</h2>
                  <span>Analyze sender, subject, and body</span>
                </div>
                <label>
                  Sender Email
                  <input name="sender" value={emailForm.sender} onChange={updateEmailForm} required />
                </label>
                <label>
                  Subject
                  <input name="subject" value={emailForm.subject} onChange={updateEmailForm} required />
                </label>
                <label>
                  Email Body
                  <textarea name="body" value={emailForm.body} onChange={updateEmailForm} rows="6" required />
                </label>
                <button className="primary-button" type="submit">
                  <Inbox size={17} />
                  Analyze Email
                </button>
                {emailResult && (
                  <div className={`result-card ${emailResult.classification === "Spam" ? "bad" : "good"}`}>
                    <strong>{emailResult.classification}</strong>
                    <span>Risk score {emailResult.score}/100</span>
                    <p>{emailResult.signals.join(", ")}</p>
                  </div>
                )}
              </form>

              <form className="panel intelligence-card" onSubmit={handleWebsiteAnalyze}>
                <div className="panel-heading">
                  <h2>Original or Fake Website</h2>
                  <span>Check website against official domain</span>
                </div>
                <label>
                  Website URL
                  <input name="url" value={websiteForm.url} onChange={updateWebsiteForm} required />
                </label>
                <label>
                  Expected Official Domain
                  <input name="expected_domain" value={websiteForm.expected_domain} onChange={updateWebsiteForm} placeholder="example.com" />
                </label>
                <button className="primary-button" type="submit">
                  <Globe2 size={17} />
                  Analyze Website
                </button>
                {websiteResult && (
                  <div className={`result-card ${websiteResult.classification.includes("Fake") ? "bad" : "good"}`}>
                    <strong>{websiteResult.classification}</strong>
                    <span>{websiteResult.domain} - score {websiteResult.score}/100</span>
                    <p>{websiteResult.signals.join(", ")}</p>
                  </div>
                )}
              </form>
            </section>

            <section className="insight-grid">
              <div className="panel">
                <div className="panel-heading">
                  <h2>Email Scan History</h2>
                  <span>Latest realtime checks</span>
                </div>
                <div className="rank-list">
                  {emailScans.map((scan) => (
                    <div className="rank-item" key={scan.id}>
                      <span>{scan.subject || scan.sender}</span>
                      <strong>{scan.classification} ({scan.score})</strong>
                    </div>
                  ))}
                  {emailScans.length === 0 && <p className="empty-state">No email scans yet.</p>}
                </div>
              </div>
              <div className="panel">
                <div className="panel-heading">
                  <h2>Website Scan History</h2>
                  <span>Latest URL checks</span>
                </div>
                <div className="rank-list">
                  {websiteScans.map((scan) => (
                    <div className="rank-item" key={scan.id}>
                      <span>{scan.detected_domain}</span>
                      <strong>{scan.classification} ({scan.score})</strong>
                    </div>
                  ))}
                  {websiteScans.length === 0 && <p className="empty-state">No website scans yet.</p>}
                </div>
              </div>
            </section>
          </>
        )}

        {activeView === "admin" && user.role === "Admin" && (
          <section className="workspace-grid">
            <form className="panel" onSubmit={handleCreateUser}>
              <div className="panel-heading">
                <h2>User Access</h2>
                <span>Create analyst or admin accounts</span>
              </div>
              <label>
                Name
                <input name="name" value={userForm.name} onChange={updateUserForm} required />
              </label>
              <label>
                Email
                <input name="email" type="email" value={userForm.email} onChange={updateUserForm} required />
              </label>
              <label>
                Password
                <input name="password" type="password" value={userForm.password} onChange={updateUserForm} required />
              </label>
              <label>
                Role
                <select name="role" value={userForm.role} onChange={updateUserForm}>
                  <option>Analyst</option>
                  <option>Admin</option>
                </select>
              </label>
              <button className="primary-button" type="submit">
                <Plus size={17} />
                Create User
              </button>
              {message && <p className="message">{message}</p>}
            </form>

            <section className="panel">
              <div className="panel-heading">
                <h2>Accounts</h2>
                <span>Role and access control</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Active</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((row) => (
                      <tr key={row.id}>
                        <td>{row.name}</td>
                        <td>{row.email}</td>
                        <td>
                          <select className="compact-select" value={row.role} onChange={(event) => handleUpdateUser(row, { role: event.target.value })}>
                            <option>Admin</option>
                            <option>Analyst</option>
                          </select>
                        </td>
                        <td>
                          <input
                            className="toggle"
                            type="checkbox"
                            checked={Boolean(row.is_active)}
                            onChange={(event) => handleUpdateUser(row, { is_active: event.target.checked })}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </section>
        )}
      </section>
    </main>
  );
}
