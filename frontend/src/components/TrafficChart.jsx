import {
  Area,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";

const data = [
  { name: "00:00", normal: 118, suspicious: 12, blocked: 4 },
  { name: "04:00", normal: 146, suspicious: 18, blocked: 6 },
  { name: "08:00", normal: 184, suspicious: 32, blocked: 11 },
  { name: "12:00", normal: 162, suspicious: 24, blocked: 8 },
  { name: "16:00", normal: 211, suspicious: 42, blocked: 15 },
  { name: "20:00", normal: 176, suspicious: 29, blocked: 10 },
  { name: "24:00", normal: 198, suspicious: 36, blocked: 13 }
];

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) {
    return null;
  }

  return (
    <div className="chart-tooltip">
      <strong>{label}</strong>
      {payload.map((item) => (
        <span key={item.dataKey} style={{ color: item.color }}>
          {item.name}: {item.value}
        </span>
      ))}
    </div>
  );
}

export default function TrafficChart() {
  return (
    <div className="telemetry-chart">
      <div className="chart-stats">
        <div>
          <span>AI confidence</span>
          <strong>96.4%</strong>
        </div>
        <div>
          <span>Anomaly trend</span>
          <strong>+18%</strong>
        </div>
        <div>
          <span>Blocked flows</span>
          <strong>67</strong>
        </div>
      </div>
      <ResponsiveContainer width="100%" height={320}>
        <ComposedChart data={data} margin={{ top: 16, right: 18, left: -12, bottom: 0 }}>
          <defs>
            <linearGradient id="normalTraffic" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.42} />
              <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.02} />
            </linearGradient>
            <linearGradient id="suspiciousTraffic" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#a78bfa" stopOpacity={0.5} />
              <stop offset="95%" stopColor="#a78bfa" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="rgba(148, 163, 184, 0.16)" vertical={false} />
          <XAxis dataKey="name" stroke="#8aa4bf" tickLine={false} axisLine={false} />
          <YAxis stroke="#8aa4bf" tickLine={false} axisLine={false} />
          <Tooltip content={<ChartTooltip />} />
          <Legend iconType="circle" wrapperStyle={{ color: "#cbd5e1", paddingTop: 12 }} />
          <Area
            type="monotone"
            dataKey="normal"
            name="Trusted traffic"
            stroke="#38bdf8"
            strokeWidth={2}
            fill="url(#normalTraffic)"
          />
          <Area
            type="monotone"
            dataKey="suspicious"
            name="Suspicious traffic"
            stroke="#a78bfa"
            strokeWidth={2}
            fill="url(#suspiciousTraffic)"
          />
          <Line
            type="monotone"
            dataKey="blocked"
            name="Blocked"
            stroke="#fb7185"
            strokeWidth={3}
            dot={{ r: 4, fill: "#fb7185", stroke: "#0b1020", strokeWidth: 2 }}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
