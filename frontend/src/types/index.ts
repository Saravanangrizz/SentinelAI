export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Finding {
  id?: number;
  title: string;
  severity: Severity;
  file_path: string;
  line: number;
  code: string;
  owasp: string;
  cvss: number;
  explanation: string;
  impact: string;
  recommendation: string;
  fix_before?: string;
  fix_after?: string;
  fix_explanation?: string;
}

export interface ArchitectureNode {
  id: string;
  label: string;
  type: string;
}

export interface ArchitectureEdge {
  source: string;
  target: string;
  label: string;
}

export interface AiReview {
  repository: {
    application_type: string;
    languages?: string[];
    framework: string;
    frameworks?: string[];
    services?: string[];
    architecture: string;
    layers?: string[];
    authentication_flow: string[];
    api_routes: { method: string; path: string; file: string }[];
    database_layer: string[];
    cloud_integrations?: string[];
    middleware: string[];
    third_party_integrations: string[];
    secrets: string[];
    configuration: string[];
    repository_structure?: string[];
    security_boundaries?: string[];
    entry_points?: string[];
    sensitive_assets?: string[];
    project_complexity: string;
    architecture_overview: string;
    architecture_layers?: Record<string, string[]>;
    ai_repository_summary?: string;
    security_posture_summary?: string[];
    attack_surface: string[];
  };
  architecture_diagram: {
    nodes: ArchitectureNode[];
    edges: ArchitectureEdge[];
  };
  security_review: {
    executive_summary: string;
    overall_risk_score: number;
    top_risks: string[];
    likely_attack_surface: string[];
    business_impact: string;
    developer_impact: string;
    estimated_remediation_time: string;
    confidence_score: number;
  };
  agents: { name: string; conclusion: string }[];
  attack_paths: {
    name: string;
    attack_goal?: string;
    steps: string[];
    required_conditions?: string[];
    exploitation_steps?: string[];
    exploit_likelihood: string;
    estimated_difficulty?: string;
    estimated_impact?: string;
    business_impact: string;
    business_consequences?: string;
    detection_difficulty?: string;
    mitigation_strategy?: string;
    mitigation_order: string[];
  }[];
  attack_graph?: {
    nodes: {
      id: string;
      label: string;
      threat: string;
      risk: string;
      evidence: string[];
      affected_files: string[];
      remediation: string;
      related_vulnerabilities: string[];
      owasp: string[];
      dependencies: string[];
    }[];
    edges: ArchitectureEdge[];
  };
  threat_model: {
    assets: string[];
    trust_boundaries: string[];
    threat_actors: string[];
    attack_surface: string[];
    entry_points: string[];
    security_assumptions: string[];
    abuse_cases: string[];
    stride: Record<string, string>;
  };
  prioritization: Record<'fix_first' | 'fix_later' | 'monitor' | 'ignore', { title: string; file: string; reason: string }[]>;
  explainable_fixes?: {
    title: string;
    file: string;
    why_this_fix: string;
    security_principle: string;
    owasp: string;
    evidence_used: string[];
    files_involved: string[];
    dependencies: string[];
    estimated_effort: string;
    possible_side_effects: string;
    risk_reduction: string;
    confidence_score: number;
  }[];
  pull_request: {
    title: string;
    commit_message: string;
    files_to_modify: string[];
    description: string;
    security_explanation: string;
    testing_checklist: string[];
  };
  reports: {
    developer: Record<string, string>;
    executive: Record<string, string>;
  };
  roadmap: { phase: string; focus: string; goal: string }[];
  security_evolution?: {
    current_score: number;
    projected_score: number;
    steps: { label: string; score: number; time: string; difficulty: string; expected_improvement: number }[];
    roadmap: { priority: string; action: string; time: string; difficulty: string; expected_improvement: string }[];
  };
  consultant_brief?: {
    opening: string;
    issues: {
      title: string;
      why_urgent: string;
      impact: string;
      evidence: string;
      fix: string;
      whether_exploitable: string;
      business_impact: string;
      estimated_risk_reduction: string;
      files_affected: string[];
      confidence: number;
    }[];
    single_fix_advice: string;
    engineer_note: string;
  };
  understanding_timeline?: { step: string; status: string; detail: string }[];
  reasoning_panel?: {
    observed_evidence: string[];
    relationships: string[];
    reasoning: string;
    confidence: number;
    alternative_interpretation: string;
    final_recommendation: string;
  };
  business_impact?: {
    title: string;
    financial_risk: string;
    operational_risk: string;
    compliance_risk: string;
    reputation_risk: string;
    customer_impact: string;
    data_exposure: string;
    downtime: string;
    recovery_cost: string;
  }[];
  executive_brief?: {
    overall_security_score: number;
    top_three_risks: string[];
    highest_business_impact: string;
    most_likely_attack_path: string;
    estimated_risk_reduction_after_fixes: string;
    seven_day_action_plan: string[];
    thirty_day_roadmap: string[];
    manager_summary: string;
  };
  live_score: {
    overall_score: number;
    confidence: number;
    risk_trend: string;
    drivers: string[];
  };
  insights: string[];
}

export interface Scan {
  id: number;
  project_name: string;
  security_score: number;
  summary: string;
  ai_review?: AiReview;
  created_at: string;
  counts: Record<Severity, number>;
  findings: Finding[];
}

export interface User {
  id: number;
  email: string;
  name: string;
}
