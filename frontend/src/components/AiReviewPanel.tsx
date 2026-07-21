import { Brain, GitPullRequest, Network, Route, ShieldAlert, Target } from 'lucide-react';
import { AiReview } from '../types';

const emptyPrioritization = { fix_first: [], fix_later: [], monitor: [], ignore: [] };

export function AiReviewPanel({ review }: { review?: AiReview }) {
  if (!review || !review.security_review || !review.repository) {
    return (
      <section className="glass mt-6 rounded-lg p-5">
        <div className="flex items-start gap-3">
          <Brain className="mt-1 h-6 w-6 text-neon" />
          <div>
            <h2 className="text-xl font-semibold">AI Security Review</h2>
            <p className="mt-2 text-sm leading-6 text-slate-600 dark:text-slate-300">
              This scan was created before autonomous security reviews were added. Run a new scan to generate repository intelligence, attack paths, threat modeling, and PR guidance.
            </p>
          </div>
        </div>
      </section>
    );
  }

  const repository = review.repository as Partial<AiReview['repository']>;
  const securityReview = review.security_review as Partial<AiReview['security_review']>;
  const architectureDiagram = review.architecture_diagram ?? { nodes: [], edges: [] };
  const agents = review.agents ?? [];
  const attackPaths = review.attack_paths ?? [];
  const prioritization = review.prioritization ?? emptyPrioritization;
  const threatModel = review.threat_model ?? { assets: [], threat_actors: [], entry_points: [], abuse_cases: [] };
  const pullRequest = review.pull_request ?? {
    title: 'No PR summary generated',
    commit_message: 'No commit message generated',
    files_to_modify: [],
    description: 'Run a new scan to generate secure pull request guidance.',
  };
  const roadmap = review.roadmap ?? [];
  const insights = review.insights ?? [];
  const consultantBrief = review.consultant_brief;
  const timeline = review.understanding_timeline ?? [];
  const reasoning = review.reasoning_panel;
  const evolution = review.security_evolution;
  const explainableFixes = review.explainable_fixes ?? [];
  const businessImpact = review.business_impact ?? [];
  const executiveBrief = review.executive_brief;
  const attackGraph = review.attack_graph;
  const priorityLabels = {
    fix_first: 'Fix First',
    fix_later: 'Fix Later',
    monitor: 'Monitor',
    ignore: 'Ignore',
  };

  return (
    <section className="mt-6 space-y-4">
      <div className="glass rounded-lg p-5">
        <div className="flex items-start gap-3">
          <Brain className="mt-1 h-6 w-6 text-neon" />
          <div>
            <h2 className="text-xl font-semibold">AI Security Review</h2>
            <p className="mt-2 text-sm leading-6 text-slate-600 dark:text-slate-300">{securityReview.executive_summary ?? 'SentinelAI completed the scan, but no AI review summary was stored for this record.'}</p>
          </div>
        </div>
        <div className="mt-4 grid gap-3 md:grid-cols-4">
          <MiniMetric label="Risk" value={`${securityReview.overall_risk_score ?? 0}/100`} />
          <MiniMetric label="Confidence" value={`${securityReview.confidence_score ?? 0}%`} />
          <MiniMetric label="Effort" value={securityReview.estimated_remediation_time ?? 'Unknown'} />
          <MiniMetric label="Complexity" value={repository.project_complexity ?? 'Unknown'} />
        </div>
      </div>

      {consultantBrief && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">AI Security Consultant</h3>
          <p className="mt-3 text-sm leading-6 text-slate-600 dark:text-slate-300">{consultantBrief.opening}</p>
          <div className="mt-4 grid gap-3 lg:grid-cols-3">
            {consultantBrief.issues.map((issue) => (
              <div key={`${issue.title}-${issue.evidence}`} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">
                <div className="font-semibold">{issue.title}</div>
                <p className="mt-2 text-slate-600 dark:text-slate-300">{issue.why_urgent}</p>
                <div className="mt-3 space-y-1 text-xs text-slate-500">
                  <div><b>Evidence:</b> {issue.evidence}</div>
                  <div><b>Impact:</b> {issue.business_impact}</div>
                  <div><b>Confidence:</b> {issue.confidence}%</div>
                </div>
              </div>
            ))}
          </div>
          <p className="mt-4 rounded-md bg-neon/10 p-3 text-sm text-emerald-800 dark:text-emerald-100">{consultantBrief.single_fix_advice}</p>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-[1.1fr_.9fr]">
        <div className="glass rounded-lg p-5">
          <h3 className="flex items-center gap-2 font-semibold"><Network size={18} /> Repository Intelligence</h3>
          <p className="mt-3 text-sm leading-6 text-slate-600 dark:text-slate-300">{repository.ai_repository_summary ?? repository.architecture_overview ?? 'Repository architecture is still being inferred.'}</p>
          <div className="mt-4 grid gap-2 md:grid-cols-2">
            <Pill label="Languages" value={(repository.languages ?? ['Unknown']).join(', ')} />
            <Pill label="Framework" value={repository.framework ?? 'Unknown'} />
            <Pill label="Architecture" value={repository.architecture ?? 'Unknown'} />
            <Pill label="Database" value={(repository.database_layer ?? ['No database layer detected']).join(', ')} />
            <Pill label="Auth" value={(repository.authentication_flow ?? ['No explicit authentication flow detected']).join(', ')} />
            <Pill label="Sensitive Assets" value={(repository.sensitive_assets ?? ['Source code']).join(', ')} />
          </div>
          <div className="mt-4">
            <h4 className="text-sm font-semibold">Security Posture Summary</h4>
            <div className="mt-2 grid gap-2 md:grid-cols-2">
              {(repository.security_posture_summary ?? []).map((item) => <div key={item} className="rounded-md bg-white/60 p-2 text-xs dark:bg-white/10">{item}</div>)}
            </div>
          </div>
        </div>
        <div className="glass rounded-lg p-5">
          <h3 className="flex items-center gap-2 font-semibold"><Route size={18} /> Architecture Diagram</h3>
          <div className="mt-4 space-y-3">
            {architectureDiagram.edges.map((edge) => {
              const source = architectureDiagram.nodes.find((node) => node.id === edge.source)?.label ?? edge.source;
              const target = architectureDiagram.nodes.find((node) => node.id === edge.target)?.label ?? edge.target;
              return (
                <div key={`${edge.source}-${edge.target}`} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">
                  {source} <span className="text-neon">-&gt;</span> {target}
                  <div className="text-xs text-slate-500">{edge.label}</div>
                </div>
              );
            })}
            {!architectureDiagram.edges.length && <p className="text-sm text-slate-500">No architecture edges were detected for this scan.</p>}
          </div>
        </div>
      </div>

      {timeline.length > 0 && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Repository Understanding Timeline</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-4">
            {timeline.map((item, index) => (
              <div key={item.step} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">
                <div className="text-xs font-semibold text-neon">0{index + 1}</div>
                <div className="mt-1 font-semibold">{item.step}</div>
                <p className="mt-2 text-xs text-slate-500">{item.detail}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="glass rounded-lg p-5">
          <h3 className="flex items-center gap-2 font-semibold"><ShieldAlert size={18} /> Multi-Agent Workflow</h3>
          <div className="mt-4 space-y-3">
            {agents.map((agent) => <div key={agent.name} className="rounded-md bg-white/60 p-3 text-sm dark:bg-white/10"><b>{agent.name}</b><p className="mt-1 text-slate-600 dark:text-slate-300">{agent.conclusion}</p></div>)}
            {!agents.length && <p className="text-sm text-slate-500">No agent summaries were generated for this scan.</p>}
          </div>
        </div>
        <div className="glass rounded-lg p-5">
          <h3 className="flex items-center gap-2 font-semibold"><Target size={18} /> Attack Path Intelligence</h3>
          <div className="mt-4 space-y-4">
            {attackPaths.map((path) => <div key={path.name} className="rounded-md bg-white/60 p-3 text-sm dark:bg-white/10"><b>{path.name}</b><div className="mt-2 flex flex-wrap gap-2">{path.steps.map((step) => <span key={step} className="rounded bg-ink px-2 py-1 text-xs text-white dark:bg-white dark:text-ink">{step}</span>)}</div><p className="mt-2 text-slate-600 dark:text-slate-300">{path.business_impact}</p><div className="mt-3 grid gap-2 text-xs text-slate-500 md:grid-cols-2"><span>Goal: {path.attack_goal ?? 'Reduce repository risk'}</span><span>Difficulty: {path.estimated_difficulty ?? path.exploit_likelihood}</span><span>Impact: {path.estimated_impact ?? path.exploit_likelihood}</span><span>Detection: {path.detection_difficulty ?? 'Medium'}</span></div></div>)}
            {!attackPaths.length && <p className="text-sm text-slate-500">No attack path was generated for this scan.</p>}
          </div>
        </div>
      </div>

      {attackGraph && attackGraph.nodes.length > 0 && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Interactive Attack Graph</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            {attackGraph.nodes.slice(0, 9).map((node) => (
              <details key={node.id} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">
                <summary className="cursor-pointer font-semibold">{node.label}</summary>
                <div className="mt-3 space-y-2 text-xs text-slate-500">
                  <p><b>Threat:</b> {node.threat}</p>
                  <p><b>Risk:</b> {node.risk}</p>
                  <p><b>Evidence:</b> {node.evidence.join(', ') || 'Repository relationship'}</p>
                  <p><b>Files:</b> {node.affected_files.join(', ') || 'Inferred from path'}</p>
                  <p><b>Remediation:</b> {node.remediation}</p>
                </div>
              </details>
            ))}
          </div>
        </div>
      )}

      <div className="glass rounded-lg p-5">
        <h3 className="font-semibold">Risk Prioritization</h3>
        <div className="mt-4 grid gap-3 md:grid-cols-4">
          {Object.entries(prioritization).map(([bucket, items]) => (
            <div key={bucket} className="rounded-md border border-slate-200 p-3 dark:border-white/10">
              <h4 className="text-sm font-semibold">{priorityLabels[bucket as keyof typeof priorityLabels]}</h4>
              <div className="mt-3 space-y-2">
                {items.slice(0, 4).map((item) => <div key={`${bucket}-${item.title}-${item.file}`} className="text-xs leading-5"><b>{item.title}</b><p className="text-slate-500">{item.reason}</p></div>)}
                {!items.length && <p className="text-xs text-slate-500">No items.</p>}
              </div>
            </div>
          ))}
        </div>
      </div>

      {explainableFixes.length > 0 && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Explainable AI Fixes</h3>
          <div className="mt-4 grid gap-3 lg:grid-cols-2">
            {explainableFixes.slice(0, 6).map((fix) => (
              <div key={`${fix.title}-${fix.file}`} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">
                <div className="font-semibold">{fix.title}</div>
                <p className="mt-2 text-slate-600 dark:text-slate-300">{fix.why_this_fix}</p>
                <div className="mt-3 grid gap-2 text-xs text-slate-500 md:grid-cols-2">
                  <span>Principle: {fix.security_principle}</span>
                  <span>OWASP: {fix.owasp}</span>
                  <span>Effort: {fix.estimated_effort}</span>
                  <span>Confidence: {fix.confidence_score}%</span>
                  <span>Risk reduction: {fix.risk_reduction}</span>
                  <span>Files: {fix.files_involved.join(', ')}</span>
                </div>
                <p className="mt-2 text-xs text-slate-500">Side effects: {fix.possible_side_effects}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {evolution && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Security Evolution</h3>
          <div className="mt-4 flex flex-wrap items-stretch gap-3">
            {evolution.steps.map((step, index) => (
              <div key={`${step.label}-${index}`} className="min-w-36 rounded-md bg-white/60 p-3 text-sm dark:bg-white/10">
                <div className="text-xs text-slate-500">{step.label}</div>
                <div className="mt-1 text-2xl font-semibold">{step.score}</div>
                <div className="mt-1 text-xs text-neon">+{step.expected_improvement} | {step.time}</div>
              </div>
            ))}
          </div>
          <div className="mt-4 grid gap-2 md:grid-cols-4">
            {evolution.roadmap.map((item) => <div key={item.priority} className="rounded-md border border-slate-200 p-3 text-xs dark:border-white/10"><b>{item.priority}</b><p className="mt-1">{item.action}</p><p className="mt-1 text-slate-500">{item.difficulty} | {item.expected_improvement}</p></div>)}
          </div>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Threat Model</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <ListBlock title="Assets" values={threatModel.assets} />
            <ListBlock title="Threat Actors" values={threatModel.threat_actors} />
            <ListBlock title="Entry Points" values={threatModel.entry_points} />
            <ListBlock title="Abuse Cases" values={threatModel.abuse_cases} />
          </div>
        </div>
        <div className="glass rounded-lg p-5">
          <h3 className="flex items-center gap-2 font-semibold"><GitPullRequest size={18} /> Secure Pull Request Generator</h3>
          <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">{pullRequest.description}</p>
          <div className="mt-4 rounded-md bg-[#10131f] p-4 text-sm text-slate-100">
            <div><b>Title:</b> {pullRequest.title}</div>
            <div><b>Commit:</b> {pullRequest.commit_message}</div>
            <div><b>Files:</b> {pullRequest.files_to_modify.join(', ') || 'No high-risk file changes required'}</div>
          </div>
        </div>
      </div>

      {reasoning && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Why I Reached This Conclusion</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-5">
            <ListBlock title="Observed Evidence" values={reasoning.observed_evidence} />
            <ListBlock title="Relationships" values={reasoning.relationships} />
            <div className="text-sm"><h4 className="font-semibold">Reasoning</h4><p className="mt-2 text-xs text-slate-600 dark:text-slate-300">{reasoning.reasoning}</p></div>
            <div className="text-sm"><h4 className="font-semibold">Confidence</h4><p className="mt-2 text-2xl font-semibold text-neon">{reasoning.confidence}%</p></div>
            <div className="text-sm"><h4 className="font-semibold">Recommendation</h4><p className="mt-2 text-xs text-slate-600 dark:text-slate-300">{reasoning.final_recommendation}</p></div>
          </div>
          <p className="mt-3 text-xs text-slate-500">Alternative interpretation: {reasoning.alternative_interpretation}</p>
        </div>
      )}

      {businessImpact.length > 0 && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Business Impact Analysis</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {businessImpact.slice(0, 8).map((impact) => (
              <div key={impact.title} className="rounded-md border border-slate-200 p-3 text-xs dark:border-white/10">
                <div className="text-sm font-semibold">{impact.title}</div>
                <p className="mt-2">Financial: {impact.financial_risk}</p>
                <p>Operational: {impact.operational_risk}</p>
                <p>Compliance: {impact.compliance_risk}</p>
                <p>Reputation: {impact.reputation_risk}</p>
                <p className="mt-2 text-slate-500">{impact.customer_impact}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {executiveBrief && (
        <div className="glass rounded-lg p-5">
          <h3 className="font-semibold">Executive Security Brief</h3>
          <p className="mt-3 text-sm leading-6 text-slate-600 dark:text-slate-300">{executiveBrief.manager_summary}</p>
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            <MiniMetric label="Score" value={`${executiveBrief.overall_security_score}/100`} />
            <MiniMetric label="Risk Reduction" value={executiveBrief.estimated_risk_reduction_after_fixes} />
            <MiniMetric label="Likely Path" value={executiveBrief.most_likely_attack_path} />
          </div>
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <ListBlock title="7-Day Action Plan" values={executiveBrief.seven_day_action_plan} />
            <ListBlock title="30-Day Roadmap" values={executiveBrief.thirty_day_roadmap} />
          </div>
        </div>
      )}

      <div className="glass rounded-lg p-5">
        <h3 className="font-semibold">AI Security Roadmap</h3>
        <div className="mt-4 grid gap-3 md:grid-cols-5">
          {roadmap.map((phase) => <div key={phase.phase} className="rounded-md bg-white/60 p-3 text-sm dark:bg-white/10"><b>{phase.phase}</b><p className="mt-1 text-neon">{phase.focus}</p><p className="mt-2 text-xs text-slate-500">{phase.goal}</p></div>)}
          {!roadmap.length && <p className="text-sm text-slate-500">No roadmap was generated for this scan.</p>}
        </div>
      </div>

      <div className="glass rounded-lg p-5">
        <h3 className="font-semibold">AI Insights</h3>
        <div className="mt-3 grid gap-2 md:grid-cols-2">
          {insights.map((insight) => <div key={insight} className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10">{insight}</div>)}
          {!insights.length && <p className="text-sm text-slate-500">No cross-repository insights were generated for this scan.</p>}
        </div>
      </div>
    </section>
  );
}

function MiniMetric({ label, value }: { label: string; value: string }) {
  return <div className="rounded-md bg-white/60 p-3 dark:bg-white/10"><div className="text-xs uppercase text-slate-500">{label}</div><div className="mt-1 font-semibold">{value}</div></div>;
}

function Pill({ label, value }: { label: string; value: string }) {
  return <div className="rounded-md border border-slate-200 p-3 text-sm dark:border-white/10"><div className="text-xs text-slate-500">{label}</div><div className="mt-1">{value}</div></div>;
}

function ListBlock({ title, values }: { title: string; values: string[] }) {
  return <div><h4 className="text-sm font-semibold">{title}</h4><ul className="mt-2 space-y-1 text-xs text-slate-600 dark:text-slate-300">{values.map((value) => <li key={value}>{value}</li>)}{!values.length && <li>No data stored for this scan.</li>}</ul></div>;
}
