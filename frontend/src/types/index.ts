export type UserRole = 'Security Analyst' | 'Security Administrator' | 'Security Manager';

export interface User {
  id: string;
  email: string;
  username: string;
  full_name: string;
  role: UserRole;
  permissions: string[];
  is_active: boolean;
  last_login_at?: string | null;
}

export interface Incident {
  id: string;
  incident_code: string;
  title: string;
  description: string;
  category: string;
  severity: 'Informational' | 'Low' | 'Medium' | 'High' | 'Critical';
  status: string;
  detection_confidence: number;
  detection_method: string;
  affected_assets: string[];
  supporting_evidence: string[];
  ai_recommendations: string[];
  mitre_techniques: string[];
  assigned_analyst_id?: string | null;
  detected_at: string;
  resolved_at?: string | null;
  updated_at: string;
  comments?: Array<{ id: string; author_name: string; comment: string; created_at: string }>;
  timeline?: Array<{ id: string; actor: string; action: string; details: string; created_at: string }>;
  related_events?: Array<{ id: string; event_id: string; timestamp: string; event_source: string; severity: string; description: string }>;
  approvals?: Array<{ id: string; proposed_action: string; justification: string; status: string; requested_by: string; review_note?: string; created_at: string }>;
}

export interface SecurityEvent {
  id: string;
  event_id: string;
  timestamp: string;
  event_source: string;
  event_category: string;
  severity: string;
  source_identifier: string;
  destination_identifier: string;
  description: string;
  detection_method: string;
  confidence_score: number;
  incident_id?: string | null;
  is_simulated: boolean;
}

export interface SecurityAlert {
  id: string;
  title: string;
  category: string;
  severity: string;
  status: string;
  confidence_score: number;
  source_identifier: string;
  detection_method: string;
  description: string;
  incident_id?: string | null;
  is_simulated: boolean;
  created_at: string;
}

export interface KnowledgeDocument {
  id: string;
  title: string;
  filename: string;
  category: string;
  chunk_count: number;
  created_at: string;
}

export interface Citation {
  document_id?: string;
  title: string;
  filename?: string;
  category: string;
  relevance_score?: number;
  excerpt: string;
}

export interface ChatMessage {
  id?: string;
  role: 'user' | 'assistant';
  content: string;
  citations?: Citation[];
  created_at?: string;
}
