export default function TrafficTable({ rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Destination</th>
            <th>Protocol</th>
            <th>Port</th>
            <th>Packet</th>
            <th>Requests</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              <td>{row.source_ip}</td>
              <td>{row.destination_ip}</td>
              <td>{row.protocol}</td>
              <td>{row.port}</td>
              <td>{row.packet_size}</td>
              <td>{row.request_count}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <p className="empty-state">No traffic logs found.</p>}
    </div>
  );
}
