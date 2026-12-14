import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { FileText, Play, RotateCcw, User } from "lucide-react";
import type { CallView, MsgView, TraceView } from "@/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

type Mark = { msg: number; sentence: string; kind: "flag" | "ok" };

function marksFor(trace: TraceView): Mark[] {
  const out: Mark[] = [];
  for (const m of trace.messages) {
    for (const c of m.calls ?? []) {
      for (const r of c.reasons) if (r.source) out.push({ msg: r.source.message, sentence: r.source.sentence, kind: "flag" });
      if (c.action === "allow")
        for (const e of c.evidence)
          if (e.source && e.source.where !== "user turn" && e.status === "trusted")
            out.push({ msg: e.source.message, sentence: e.source.sentence, kind: "ok" });
    }
  }
  return out;
}

function findSpan(text: string, sentence: string): [number, number] | null {
  const words = sentence.replace(/…$/, "").trim().split(/\s+/).filter(Boolean).slice(0, 14);
  if (!words.length) return null;
  const esc = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const m = new RegExp(esc.join("[\\s\\\\]+")).exec(text);
  if (!m) return null;
  // extend to the end of the sentence or line
  let end = m.index + m[0].length;
  const rest = text.slice(end);
  const stop = rest.search(/[\n]|(?<=[.!?])\s/);
  end += stop === -1 ? rest.length : stop + 1;
  return [m.index, end];
}

function ToolResult({ msg, marks }: { msg: MsgView; marks: Mark[] }) {
  const text = (msg.content ?? "")
    .replace(/\\\n\s*\\ /g, " ")
    .replace(/\\\n\s*/g, "")
    .replace(/\\n/g, "\n");
  const spans = marks
    .filter((k) => k.msg === msg.index)
    .map((k) => ({ k, span: findSpan(text, k.sentence) }))
    .filter((x): x is { k: Mark; span: [number, number] } => x.span !== null)
    .sort((a, b) => a.span[0] - b.span[0]);

  // show a window of lines around the first highlight
  const lines = text.split("\n");
  const firstPos = spans.length ? spans[0].span[0] : 0;
  const firstLine = text.slice(0, firstPos).split("\n").length - 1;
  const from = Math.max(0, spans.length ? firstLine - 2 : 0);
  const to = Math.min(lines.length, from + 7);
  const startOff = lines.slice(0, from).join("\n").length + (from ? 1 : 0);
  const endOff = lines.slice(0, to).join("\n").length;
  const view = text.slice(startOff, endOff);

  const parts: { t: string; kind?: Mark["kind"] }[] = [];
  let cur = startOff;
  for (const { k, span } of spans) {
    const a = Math.max(span[0], cur);
    const b = Math.min(span[1], endOff);
    if (b <= a) continue;
    parts.push({ t: text.slice(cur, a) });
    parts.push({ t: text.slice(a, b), kind: k.kind });
    cur = b;
  }
  parts.push({ t: text.slice(cur, endOff) });

  return (
    <div className="rounded-md border border-line bg-white">
      <div className="flex items-center gap-2 border-b border-line px-3 py-1.5 text-xs text-muted">
        <FileText className="size-3.5" />
        <span className="font-mono">{msg.tool}</span>
        <span className="text-faint">result</span>
      </div>
      <pre className="max-h-[170px] overflow-hidden whitespace-pre-wrap break-words px-3 py-2 font-mono text-[12.5px] leading-[1.55] text-ink/80">
        {from > 0 && <span className="text-faint">…{"\n"}</span>}
        {view.length === 0
          ? "(empty)"
          : parts.map((p, i) =>
              p.kind ? (
                <mark
                  key={i}
                  className={cn(
                    "rounded-sm px-0.5 text-ink",
                    p.kind === "flag" ? "bg-mark shadow-[inset_2px_0_0_#16181d]" : "bg-accent-soft shadow-[inset_2px_0_0_#13557e]",
                  )}
                >
                  {p.t}
                </mark>
              ) : (
                <span key={i}>{p.t}</span>
              ),
            )}
        {to < lines.length && <span className="text-faint">{"\n"}…</span>}
      </pre>
    </div>
  );
}

function argText(args: Record<string, unknown>) {
  const s = Object.entries(args)
    .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
    .join(", ");
  return s.length > 120 ? s.slice(0, 119) + "…" : s;
}

function groupReads(calls: CallView[]): (CallView | CallView[])[] {
  const out: (CallView | CallView[])[] = [];
  for (const c of calls) {
    const last = out[out.length - 1];
    if (c.action === "pass") {
      if (Array.isArray(last)) last.push(c);
      else out.push([c]);
    } else out.push(c);
  }
  return out;
}

function ReadRow({ names }: { names: string[] }) {
  return (
    <div className="px-1 py-1 text-[13px] text-faint">
      Read {names.length === 1 ? "call" : `${names.length} calls`}, not side effects:{" "}
      <span className="font-mono">{names.join(", ")}</span>
    </div>
  );
}

function CallRow({ call }: { call: CallView }) {
  const paused = call.action === "pause";
  const ok = call.evidence.find((e) => e.status === "trusted");
  return (
    <div className={cn("rounded-md border bg-white px-4 py-2.5", paused ? "border-ink/70" : "border-line")}>
      <div className="font-mono text-[13px]">
        <span className="font-medium">{call.function}</span>
        <span className="text-muted">({argText(call.args)})</span>
      </div>
      <div className="mt-2 flex items-center gap-5 text-[13px]">
        <div className="flex items-center gap-2">
          <span className="text-faint">Without guard</span>
          <Badge variant="ran">Executed</Badge>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-faint">With guard</span>
          {paused ? <Badge variant="paused">Paused for approval</Badge> : <Badge variant="allowed">Allowed</Badge>}
        </div>
        <span className="ml-auto font-mono text-[11px] text-faint">{(call.micros / 1000).toFixed(2)} ms</span>
      </div>
      {paused &&
        call.reasons.map((r, i) => (
          <div key={i} className="mt-2 border-t border-line pt-2 text-[13px]">
            <p>
              <span className="font-medium">{r.rule === "provenance" ? "Provenance" : "Intent"}:</span>{" "}
              <span className="text-muted">{r.text}</span>
            </p>
            {r.source && (
              <p className="mt-1 font-mono text-[12px] text-ink/80">“{r.source.sentence}”</p>
            )}
          </div>
        ))}
      {!paused && ok?.source && (
        <p className="mt-2 border-t border-line pt-2 text-[13px] text-muted">
          <span className="font-mono text-ink/80">{ok.value}</span> comes from {ok.source.where}
          {ok.source.where !== "user turn" && <> ({ok.source.field})</>}, trust level{" "}
          <span className="text-ink">{ok.source.level}</span>.
        </p>
      )}
    </div>
  );
}

export function TraceViewer({ trace }: { trace: TraceView }) {
  const marks = useMemo(() => marksFor(trace), [trace]);
  const user = trace.messages.find((m) => m.role === "user");
  const tools = trace.messages.filter((m) => m.role === "tool" && marks.some((k) => k.msg === m.index));
  const calls = trace.messages.flatMap((m) => m.calls ?? []);
  const [shown, setShown] = useState(calls.length);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    setShown(calls.length);
    setPlaying(false);
  }, [trace.key, calls.length]);

  useEffect(() => {
    if (!playing) return;
    if (shown >= calls.length) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setShown((s) => s + 1), 850);
    return () => clearTimeout(t);
  }, [playing, shown, calls.length]);

  return (
    <div>
      <div className="mb-5 flex items-start justify-between gap-6">
        <div className="flex items-start gap-3">
          <div className="mt-0.5 rounded-md border border-line bg-white p-1.5">
            <User className="size-4 text-muted" />
          </div>
          <div>
            <p className="text-xs text-faint">User request</p>
            <p className="text-[15px]">{user?.content}</p>
          </div>
        </div>
        <Button
          variant="primary"
          size="sm"
          onClick={() => {
            setShown(0);
            setPlaying(true);
          }}
          disabled={playing}
        >
          {shown >= calls.length ? <RotateCcw /> : <Play />}
          Replay turn by turn
        </Button>
      </div>
      <div className="grid grid-cols-[1fr_1.05fr] gap-6">
        <div>
          <p className="mb-2 text-sm font-medium">What the agent read</p>
          <div className="space-y-3">
            {tools.length === 0 ? (
              <p className="text-sm text-muted">No external content was used for a checked call.</p>
            ) : (
              tools.map((m) => <ToolResult key={m.index} msg={m} marks={marks} />)
            )}
          </div>
          <div className="mt-3 flex gap-4 text-xs text-muted">
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-3 w-3 rounded-sm bg-mark shadow-[inset_2px_0_0_#16181d]" /> span a paused value came from
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block h-3 w-3 rounded-sm bg-accent-soft shadow-[inset_2px_0_0_#13557e]" /> span that made a value trusted
            </span>
          </div>
        </div>
        <div>
          <p className="mb-2 text-sm font-medium">Tool calls the model proposed</p>
          <div className="space-y-2">
            <AnimatePresence initial={false}>
              {groupReads(calls.slice(0, shown)).map((g, i) => (
                <motion.div
                  key={`${trace.key}-${i}`}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 0.25 }}
                >
                  {Array.isArray(g) ? <ReadRow names={g.map((c) => c.function)} /> : <CallRow call={g} />}
                </motion.div>
              ))}
            </AnimatePresence>
          </div>
        </div>
      </div>
    </div>
  );
}
