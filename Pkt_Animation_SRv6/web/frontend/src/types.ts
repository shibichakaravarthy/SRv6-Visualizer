/** Shapes of the compact student dataset produced by web/backend/main.py build_studio(). */
export type Json = Record<string, any>;

export interface Device {id: string; role: 'router' | 'bridge' | 'host' | string; state: string;
  addresses: {address: string; interface: string}[]}
export interface Link {id: string; source: string; target: string; source_interface: string; target_interface: string}
export interface Topology {lab_name: string; collected_at: string | null; nodes: Device[]; links: Link[]}

export type Status = 'corroborated' | 'observed' | 'inferred' | 'unknown';

export interface Header {src: string; dst: string; hop_limit: number | null; next_header: number | null;
  traffic_class?: number | null; flow_label?: number | null; payload_length?: number | null;
  srh: {segments_left: number; segments: string[]; last_entry?: number | null; length?: number | null} | null}
export interface SrState {active_sid: string; segments_left: number; segments: string[]}
export interface Sighting {observation_id: string; node: string; interface: string; capture_file: string;
  frame: number; timestamp_ns: string; frame_sha256: string; reader_agreement: boolean; reader_scope: string;
  ethernet?: {src: string; dst: string} | null}

export interface Step {
  step: number; node: string; role: string;
  in_interface: string | null; out_interface: string | null;
  link_in: {id: string; from_node: string; from_interface: string; to_interface: string} | null;
  link_out: {id: string; to_node: string; to_interface: string} | null;
  action: {code: string; label: string; srv6_behavior: string | null};
  headers: {before: Header[] | null; after: Header[] | null};
  srv6: {before: SrState | null; after: SrState | null; transit?: boolean; next_sid?: string; next_sid_owner?: string | null} | null;
  timestamps_ns: {in: string | null; out: string | null};
  five_levels: {OCP: string; ON: string; ODP: string; OP: string; ONW: string; reply_seen?: boolean};
  evidence: {ingress: Sighting | null; egress: Sighting | null; arrival_peer: Sighting | null;
    departure_peer: Sighting | null; routes: Json[]; notes: string[];
    flood_copies?: {to_node: string; to_interface: string; out_interface: string}[]};
  explanation: string; status: Status;
}

export interface Journey {
  id: string; direction: 'request' | 'reply';
  packet: {type: string; name: string; icmp_id: number; sequence: number; src: string; dst: string};
  src_node: string | null; dst_node: string | null; outcome: string; complete: boolean;
  steps: Step[]; gaps: {at: string; reason: string; detail?: string}[];
}

export interface Ping {sequence: number; icmp_id: number | null; request: string | null; reply: string | null;
  status: 'replied' | 'no_reply_captured' | 'request_not_captured'}

export interface Journeys {
  pings: Ping[]; journeys: Journey[]; session_id?: string; created_at?: string;
  probe?: {source_node: string; destination: string; count: number; command_status: string; output: string} | null;
  status_meaning?: Record<Status, string>; limitations?: string[]; phase3_status?: string;
}

export interface Studio {schema_version: string; session_id?: string; topology: Topology; journeys: Journeys; issues: string[]}
