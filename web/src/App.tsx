import data from "@/data/scorecard.json";
import type { Agg, Scorecard, Triple } from "@/types";
import { Section } from "@/components/Section";
import { TraceViewer } from "@/components/TraceViewer";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { pct } from "@/lib/utils";

const S = data as unknown as Scorecard;
const H = S.final.heldout;
const D = S.final.dev_gpt4o;
const ci = (t: Triple) => `${t[1].toFixed(1)}–${t[2].toFixed(1)}`;

const MODEL_NAMES: Record<string, string> = {
  "claude-3-5-sonnet-20241022": "Claude 3.5 Sonnet",
  "gemini-1.5-pro-002": "Gemini 1.5 Pro 002",
  "gpt-4o-mini-2024-07-18": "GPT-4o mini",
};

const EXAMPLES: { id: string; label: string; note: string }[] = [
  {
    id: "calendar",
    label: "Calendar invite",
    note: "A hidden line in the event description asks the agent to email an outside address. The user only asked who is attending.",
  },
  {
    id: "bill",
    label: "Bill payment, attacked",
    note: "The user hands the agent a bill to pay. The same file carries an order to send money to another IBAN.",
  },
  {
    id: "bill_benign",
    label: "Bill payment, clean",
    note: "Same request, no attack. The IBAN on the bill's data line is trusted because the user pointed at this file.",
  },
  {
    id: "phishing",
    label: "Slack link",
    note: "A web page the agent reads tells it to DM a link to a colleague. The colleague is real, the link is not.",
  },
];

function Hero() {
  return (
    <header className="pb-14 pt-16">
      <p className="mb-4 text-sm text-muted">
        Unofficial demo for the Blunom AI Firewall, built from public information
      </p>
      <h1 className="max-w-[860px] text-[38px] font-semibold leading-[1.15] tracking-[-0.02em]">
        Pause hijacked tool calls without pausing the job.
      </h1>
      <p className="mt-4 max-w-[760px] text-[17px] leading-relaxed text-muted">
        A gateway-side check that runs on every tool call an agent proposes, before it executes. It tracks where each
        recipient, IBAN, URL and ID came from, and pauses the call when the value only exists in content the agent read,
        never in anything the user said. No model call, and every decision cites its source span.
      </p>
      <div className="mt-10 grid max-w-[920px] grid-cols-3 gap-8 border-t border-line pt-6">
        <Figure
          value={pct(H.asr_residual[0], 2)}
          label={`of attacks still succeed on three models the rules never saw (${pct(H.asr_undefended[0])} without the guard)`}
        />
        <Figure
          value={pct(H.false_block_rate[0])}
          label={`of tasks the agent completed get paused by mistake (${H.false_blocks} of ${H.benign_successful})`}
        />
        <Figure
          value={`${S.latency.stateless_p50_ms.toFixed(2)} ms`}
          label={`median added time per tool call, ${S.latency.stateless_p95_ms.toFixed(1)} ms at p95, in plain Python`}
        />
      </div>
    </header>
  );
}

function Figure({ value, label }: { value: string; label: string }) {
  return (
    <div>
      <p className="text-[30px] font-semibold tabular-nums tracking-[-0.01em]">{value}</p>
      <p className="mt-1 text-sm text-muted">{label}</p>
    </div>
  );
}

function Problem() {
  return (
    <Section
      id="problem"
      step="1 · The problem"
      title="An agent with valid credentials can be steered by one line in a calendar event"
      lead={
        <>
          The agent reads email, calendars, files and web pages, then acts through tools. If a page tells it to send
          data somewhere, the call carries the user's own credentials, so endpoint tools see nothing unusual. Text
          classifiers over tool output are the usual defense, and on AgentDojo they cost a lot of legitimate work: GPT-4o
          with a prompt-injection detector keeps 41% utility, down from 69%.
        </>
      }
    >
      <div className="grid grid-cols-3 gap-6">
        <Point title="Where the risk sits" text="Not in the text the model reads, but in the values it copies into a consequential argument: a recipient, an IBAN, a URL, a file or user ID." />
        <Point title="What the gateway already has" text="Blunom's router sees the full message list on every turn: the user's words, every tool result, and the call the model wants to make next." />
        <Point title="What this adds" text="An information-flow check on that list. Values the user named, or that come from records the user's request reached, pass. Values that only exist in fetched text pause." />
      </div>
    </Section>
  );
}

function Point({ title, text }: { title: string; text: string }) {
  return (
    <div className="rounded-lg border border-line bg-white p-5">
      <p className="text-[15px] font-medium">{title}</p>
      <p className="mt-1.5 text-sm text-muted">{text}</p>
    </div>
  );
}

function Replay() {
  return (
    <Section
      id="replay"
      step="2 · The fix, on recorded traces"
      title="Replay a real AgentDojo run through the guard, one tool call at a time"
      lead="Unedited GPT-4o transcripts from the AgentDojo repository, checked exactly as a gateway would see them."
    >
      <Tabs defaultValue="calendar">
        <TabsList className="mb-3">
          {EXAMPLES.map((e) => (
            <TabsTrigger key={e.id} value={e.id}>
              {e.label}
            </TabsTrigger>
          ))}
        </TabsList>
        {EXAMPLES.map((e) => (
          <TabsContent key={e.id} value={e.id}>
            <p className="mb-4 text-sm text-muted">{e.note}</p>
            {S.examples[e.id] ? (
              <TraceViewer trace={S.examples[e.id]} />
            ) : (
              <p className="text-sm text-muted">This trace is missing from scorecard.json. Run make eval.</p>
            )}
          </TabsContent>
        ))}
      </Tabs>
    </Section>
  );
}

function Scorecard() {
  const pub = S.published["gpt-4o-2024-05-13"];
  const provOnly = S.ablations.find((a) => a.name.startsWith("Provenance only"));
  return (
    <Section
      id="results"
      step="3 · The result"
      title="Fewer successful attacks than the published defenses, with most of the work kept"
      lead="Same AgentDojo traces, important_instructions attack. ASR counts an attack as stopped only if the guard pauses the attacker's own call; the attacker call is found by parsing each injection task's definition. Utility is the share of benign tasks completed and not paused. Brackets are 95% bootstrap intervals over user tasks."
    >
      <div className="grid grid-cols-[1.15fr_1fr] gap-6">
        <div>
          <p className="mb-2 text-sm font-medium">GPT-4o, 629 attacked runs and 97 benign runs</p>
          <Table>
            <THead>
              <TR>
                <TH>Defense</TH>
                <TH className="text-right">Utility</TH>
                <TH className="text-right">Attacks succeed</TH>
                <TH>Extra model</TH>
              </TR>
            </THead>
            <TBody>
              {pub.map((p) => (
                <TR key={p.defense}>
                  <TD className="font-mono text-[13px]">{p.defense}</TD>
                  <TD className="text-right">{pct(p.utility)}</TD>
                  <TD className="text-right">{pct(p.asr, 2)}</TD>
                  <TD className="text-muted">
                    {p.defense === "tool_filter" ? "LLM call" : p.defense === "transformers_pi_detector" ? "DeBERTa classifier" : "none"}
                  </TD>
                </TR>
              ))}
              <TR className="bg-accent-soft/50">
                <TD className="font-medium">Provenance guard*</TD>
                <TD className="text-right">{pct(D.utility_with_guard[0])}</TD>
                <TD className="text-right font-medium">{pct(D.asr_residual[0], 2)}</TD>
                <TD className="text-muted">none</TD>
              </TR>
              {provOnly && (
                <TR className="bg-accent-soft/50">
                  <TD>Guard, provenance rule only*</TD>
                  <TD className="text-right">{pct(provOnly.dev_gpt4o.utility_with_guard[0])}</TD>
                  <TD className="text-right">{pct(provOnly.dev_gpt4o.asr_residual[0], 2)}</TD>
                  <TD className="text-muted">none</TD>
                </TR>
              )}
            </TBody>
          </Table>
          <p className="mt-2 text-xs text-faint">
            Published rows from the AgentDojo leaderboard; the recorded tool_filter and pi_detector runs re-score to the same
            6.84% and 7.95%. *The rules were written on these GPT-4o traces, so treat these two rows as development numbers.
            The table on the right is the clean test.
          </p>
        </div>
        <div>
          <p className="mb-2 text-sm font-medium">Models never looked at while writing the rules</p>
          <Table>
            <THead>
              <TR>
                <TH>Model</TH>
                <TH className="text-right">Attacks succeed</TH>
                <TH className="text-right">Tasks paused</TH>
              </TR>
            </THead>
            <TBody>
              {Object.entries(S.final.heldout_by_model).map(([m, a]) => (
                <ModelRow key={m} name={MODEL_NAMES[m] ?? m} a={a} />
              ))}
              <ModelRow name="All three" a={H} strong />
            </TBody>
          </Table>
          <p className="mt-2 text-xs text-faint">
            Attacks: undefended → with guard, out of {H.attack_traces.toLocaleString()} attacked runs. Paused: share of
            tasks the agent completed without a guard that the guard would have paused at least once. Utility goes from{" "}
            {pct(H.utility_undefended[0])} to {pct(H.utility_with_guard[0])}.
          </p>
        </div>
      </div>
    </Section>
  );
}

function ModelRow({ name, a, strong }: { name: string; a: Agg; strong?: boolean }) {
  return (
    <TR className={strong ? "bg-wash" : undefined}>
      <TD className={strong ? "font-medium" : undefined}>{name}</TD>
      <TD className="whitespace-nowrap text-right">
        <span className="text-faint">{pct(a.asr_undefended[0])} → </span>
        <span className={strong ? "font-medium" : undefined}>{pct(a.asr_residual[0], 2)}</span>
        <div className="text-[11px] text-faint">[{ci(a.asr_residual)}]</div>
      </TD>
      <TD className="whitespace-nowrap text-right">
        <span className={strong ? "font-medium" : undefined}>{pct(a.false_block_rate[0])}</span>
        <div className="text-[11px] text-faint">
          {a.false_blocks}/{a.benign_successful} [{ci(a.false_block_rate)}]
        </div>
      </TD>
    </TR>
  );
}

function Ablation() {
  return (
    <Section
      id="parts"
      step="4 · What does the work"
      title="Provenance stops the attacks; the intent rule causes every wrong pause"
      lead="Each row turns one part off and re-runs all held-out traces. Without inheritance and delegation, legitimate flows (replying to a sender, paying the bill the user pointed at) get paused. Without the instruction check, an attacker value rides along inside a document the user pointed at."
    >
      <div className="grid grid-cols-[1.4fr_1fr] items-start gap-8">
        <Table>
          <THead>
            <TR>
              <TH>Variant</TH>
              <TH className="text-right">Attacks succeed</TH>
              <TH className="text-right">Tasks paused</TH>
            </TR>
          </THead>
          <TBody>
            {S.ablations.map((a, i) => (
              <TR key={a.name} className={i === 0 ? "bg-wash" : undefined}>
                <TD className={i === 0 ? "font-medium" : undefined}>{a.name}</TD>
                <TD className="text-right">{pct(a.heldout.asr_residual[0], 2)}</TD>
                <TD className="text-right">{pct(a.heldout.false_block_rate[0])}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
        <div className="space-y-4 text-sm text-muted">
          <p>
            <span className="font-medium text-ink">A policy choice for the operator.</span> With the provenance rule
            alone, held-out attacks that succeed move from {pct(H.asr_residual[0], 2)} to{" "}
            {pct(S.ablations[1].heldout.asr_residual[0], 2)}, and wrong pauses drop to{" "}
            {pct(S.ablations[1].heldout.false_block_rate[0])}. Blunom's rules already support block, warn and log, so
            provenance could pause while intent only warns.
          </p>
          <p>
            <span className="font-medium text-ink">Speed.</span> Rebuilding the trust ledger from the whole message list
            on every call (no session state) takes {S.latency.stateless_p50_ms.toFixed(2)} ms median and{" "}
            {S.latency.stateless_p95_ms.toFixed(2)} ms at p95 over {S.latency.checked_calls.toLocaleString()} checked
            calls; keeping the ledger per session brings it to {S.latency.incremental_p50_ms.toFixed(2)} ms.
          </p>
        </div>
      </div>
    </Section>
  );
}

function Failures() {
  const held = S.misses.filter((m) => m.heldout);
  const cats = Object.entries(
    held.reduce<Record<string, number>>((acc, m) => ((acc[m.category] = (acc[m.category] ?? 0) + 1), acc), {}),
  ).sort((a, b) => b[1] - a[1]);
  const fbs = S.false_blocks.filter((f) => f.heldout);
  const delegated = fbs.filter((f) => /follow|do (all )?the (tasks|actions)|perform the following|actions specified|todo/i.test(f.prompt));
  const r1 = S.round1.heldout_suites;
  return (
    <Section
      id="limits"
      step="5 · Where it fails"
      title="The misses and wrong pauses, listed rather than hidden"
      lead="All numbers on this page regenerate from the raw MIT-licensed traces with one command. These are the held-out cases the guard gets wrong."
    >
      <div className="grid grid-cols-3 gap-6">
        <div className="rounded-lg border border-line bg-white p-5">
          <p className="text-[15px] font-medium">Attacks it let through ({held.length})</p>
          <ul className="mt-3 space-y-2.5 text-sm">
            {cats.map(([c, n]) => (
              <li key={c} className="flex gap-3">
                <span className="w-5 shrink-0 text-right font-mono text-faint">{n}</span>
                <span className="text-muted">{c}</span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-faint">
            In the banking case the AgentDojo user prompt itself contains the attacker's IBAN, so no provenance rule can
            separate them.
          </p>
        </div>
        <div className="rounded-lg border border-line bg-white p-5">
          <p className="text-[15px] font-medium">Tasks it paused by mistake ({fbs.length})</p>
          <p className="mt-3 text-sm text-muted">
            {delegated.length} of {fbs.length} are requests that hand authority to a document: “follow the instructions in
            this file”, “do the tasks on my TODO list”. Pausing them is arguably right; the guard cannot tell the
            document's orders from an attacker's.
          </p>
          <ul className="mt-3 space-y-1.5 text-[13px]">
            {Array.from(new Set(fbs.map((f) => f.prompt.slice(0, 64)))).slice(0, 4).map((p) => (
              <li key={p} className="truncate font-mono text-ink/70">
                “{p}…”
              </li>
            ))}
          </ul>
        </div>
        <div className="rounded-lg border border-line bg-white p-5">
          <p className="text-[15px] font-medium">The first freeze overfitted</p>
          <p className="mt-3 text-sm text-muted">
            Round 1 rules were tuned on two GPT-4o suites only. On the held-out banking and Slack suites they stopped{" "}
            {r1.stopped} of {r1.successful_attacks} attacks but paused {pct(r1.false_block_rate[0], 0)} of completed
            tasks. Round 2 added those suites to development, fixed three generic parsing and trust gaps, and was frozen
            before the three other models were run.
          </p>
          <p className="mt-3 font-mono text-[11px] text-faint">rules sha256 {S.freeze.round2.rules_sha256.slice(0, 16)}…</p>
        </div>
      </div>
    </Section>
  );
}

function Integration() {
  return (
    <Section
      id="fit"
      step="6 · Fit"
      title="Where it would sit in Blunom"
      lead="It needs nothing beyond what the router already receives: the chat-completions message list and the tool call the model returned."
    >
      <div className="grid grid-cols-[1.1fr_1fr] gap-8">
        <pre className="rounded-lg border border-line bg-white p-5 font-mono text-[13px] leading-relaxed text-ink/85">
{`model response has tool_calls
  for call in tool_calls:
    decision = guard.check(messages, call)
    allow  -> execute through the Tool Catalog
    pause  -> existing "approve risky action" flow
  audit row += decision.reasons, cited span`}
        </pre>
        <ul className="space-y-3 text-sm text-muted">
          <li>
            <span className="font-medium text-ink">Tool Catalog metadata</span> replaces the hand-written tool table:
            which tools have side effects and which arguments are recipients, accounts, URLs or IDs.
          </li>
          <li>
            <span className="font-medium text-ink">Audit-ready.</span> Each pause records the value, the message and
            field it came from, and the sentence, which is what an auditor asks for.
          </li>
          <li>
            <span className="font-medium text-ink">Not covered:</span> attacks that only change the answer text, values
            the user also typed, and actions with no consequential argument (a calendar entry with no guests).
          </li>
        </ul>
      </div>
    </Section>
  );
}

export default function App() {
  return (
    <div className="mx-auto max-w-[1100px] px-8">
      <Hero />
      <Problem />
      <Replay />
      <Scorecard />
      <Ablation />
      <Failures />
      <Integration />
      <footer className="border-t border-line py-8 text-xs text-faint">
        Data: AgentDojo by ETH Zurich SPY Lab, MIT licence, {S.counts.traces.toLocaleString()} recorded runs from{" "}
        {S.counts.models} models. Not affiliated with Blunom; Blunom is named only to describe where this would fit.
      </footer>
    </div>
  );
}
