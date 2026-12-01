export interface Packet {
  id: number;
  timestamp: string;
  ts_epoch_micros: number;
  src: string;
  src_port: number;
  dst: string;
  dst_port: number;
  protocol: string;
  length: number;
  info: string;
  payload_preview: string;
  raw_bytes: number[];
  tcp_seq: number;
  tcp_ack: number;
  tcp_flags: number;
  tcp_payload_len: number;
  interface: string;
}

export interface AiAnalysis {
  summary: string;
  findings: AiFinding[];
  top_endpoints: string[];
  total_risk_score: number;
}

export interface AiFinding {
  category: "security" | "performance" | "compliance";
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  detail: string;
  mitre_id: string | null;
  evidence: string;
  recommendation: string;
}

export interface AiRisk { level: string; detail: string; }

export interface ExportReport {
  title: string;
  totalPackets: number;
  protocolDistribution: Record<string, number>;
  risks: AiRisk[];
  endpoints: string[];
  topTalkers: { ip: string; count: number }[];
  advice: string;
  timestamp: string;
}

export interface AiConfig {
  provider: 'deepseek' | 'openai' | 'ollama' | 'custom';
  api_key: string;
  model: string;
  base_url: string;
  temperature: number;
  max_tokens: number;
  tls_keylog_path: string;
}
