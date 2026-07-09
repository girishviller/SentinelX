const severityClass = {
  Critical: "critical",
  High: "high",
  Medium: "medium",
  Low: "low"
};

export default function AlertTable({ alerts, onStatusChange, onSelectAlert }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Destination</th>
            <th>Attack</th>
            <th>Severity</th>
            <th>Status</th>
            {(onStatusChange || onSelectAlert) && <th>Action</th>}
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id}>
              <td>{alert.source_ip}</td>
              <td>{alert.destination_ip}</td>
              <td>{alert.attack_type}</td>
              <td>
                <span className={`severity ${severityClass[alert.severity] || "low"}`}>
                  {alert.severity}
                </span>
              </td>
              <td>{alert.status}</td>
              {(onStatusChange || onSelectAlert) && (
                <td>
                  <div className="table-actions">
                    {onStatusChange && (
                      <select
                        className="compact-select"
                        value={alert.status}
                        onChange={(event) => onStatusChange(alert.id, event.target.value)}
                      >
                        <option>Open</option>
                        <option>Investigating</option>
                        <option>Resolved</option>
                      </select>
                    )}
                    {onSelectAlert && (
                      <button className="small-button" type="button" onClick={() => onSelectAlert(alert)}>
                        Notes
                      </button>
                    )}
                  </div>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
      {alerts.length === 0 && <p className="empty-state">No alerts detected.</p>}
    </div>
  );
}
