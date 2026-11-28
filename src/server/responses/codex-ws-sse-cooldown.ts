import { createHmac, randomBytes } from "node:crypto";
import { captureConfigGeneration } from "../../lib/state-store-sweeper";
import type { OcxConfig } from "../../types";
import { codexWsSocketDeathStage, readCodexWsStage } from "./codex-ws-wire";

// Consecutive reported disconnects took 83–86 s each (#8934); the window spans sequential turns.
const FAILURE_WINDOW_MS = 5 * 60_000;
const COOLDOWN_MS = 30_000;
const MAX_SCOPES = 256;

type SocketDeath = { stage: "pre-header" | "protocol-prelude"; closeCode?: number };
type Evidence = SocketDeath | "response-event" | "neutral";
type Notice = (transport: "sse" | "ws-probe", failure: SocketDeath) => void;
type Entry = { kind: "normal"; failures: number; expires: number; epoch: number; failedAt?: number }
  | { kind: "cooling"; until: number; epoch: number; probe: boolean;
      failure: SocketDeath; loggedSse?: boolean; loggedProbe?: boolean };
type Selection = { transport: "sse" } | { transport: "ws"; probe: boolean; finish(evidence: Evidence): void };

export interface CodexWsCooldownRequest {
  readonly epoch: number;
  used: boolean;
}

/** Memory-only and bounded. Decisions never feed the request owner's replay or account-health gates. */
export class CodexWsSseCooldown {
  private epoch = 0;
  private readonly entries = new Map<string, Entry>();

  constructor(private readonly now: () => number = () => performance.now(),
    private readonly capacity = MAX_SCOPES, private readonly notice?: Notice) {}

  request(): CodexWsCooldownRequest {
    return { epoch: this.epoch, used: false };
  }

  private prune(now: number): void {
    for (const [scope, entry] of this.entries) {
      // An overdue probe is still an in-flight probe. The exchange owns its existing lifetime.
      if (entry.kind === "normal" ? now >= entry.expires : !entry.probe && now >= entry.until + FAILURE_WINDOW_MS) {
        this.entries.delete(scope);
      }
    }
  }

  private evictRecovered(): boolean {
    for (const [scope, entry] of this.entries) {
      if (entry.kind === "normal" && entry.failures === 0) {
        this.entries.delete(scope);
        return true;
      }
    }
    return false;
  }

  select(scope: string, request: CodexWsCooldownRequest): Selection | undefined {
    if (request.used) return;
    request.used = true;
    const now = this.now();
    this.prune(now);
    const entry = this.entries.get(scope);
    // Preserve the ordinary path for turns already in ingress when this route changed.
    if (entry && request.epoch < entry.epoch) return;
    if (entry?.kind === "cooling") {
      if (now < entry.until || entry.probe) {
        if (!entry.loggedSse) {
          entry.loggedSse = true;
          this.notice?.("sse", entry.failure);
        }
        return { transport: "sse" };
      }
      entry.probe = true;
      if (!entry.loggedProbe) {
        entry.loggedProbe = true;
        this.notice?.("ws-probe", entry.failure);
      }
      let finished = false;
      return { transport: "ws", probe: true, finish: evidence => {
        if (finished) return;
        finished = true;
        if (this.entries.get(scope) !== entry || !entry.probe) return;
        entry.probe = false;
        const settledAt = this.now();
        if (typeof evidence === "object") {
          // Keep earlier requests on their originally selected WS lane rather than treating them
          // as part of a cooldown that was reactivated after they arrived.
          entry.epoch = ++this.epoch;
          entry.until = settledAt + COOLDOWN_MS;
          entry.failure = evidence;
          entry.loggedSse = false;
          entry.loggedProbe = false;
        } else if (evidence === "response-event") {
          this.entries.set(scope, { kind: "normal", failures: 0, epoch: ++this.epoch, expires: settledAt + FAILURE_WINDOW_MS });
        }
        // Abort, no send, or other unclassified result makes no health claim.
      } };
    }

    const startedAtEpoch = this.epoch;
    const selectedAt = now;
    let finished = false;
    return { transport: "ws", probe: false, finish: evidence => {
      if (finished) return;
      finished = true;
      if (evidence === "neutral") return;
      const settledAt = this.now();
      // After the evidence horizon, an old in-flight selection must not recreate a
      // pruned scope or erase a failure recorded by a newer turn.
      if (settledAt - selectedAt >= FAILURE_WINDOW_MS) return;
      this.prune(settledAt);
      const current = this.entries.get(scope);
      if (current?.kind === "cooling" || (current && current.epoch > startedAtEpoch)) return;
      if (evidence === "response-event") {
        if (current && current.failures > 0 && (current.failedAt === undefined || selectedAt >= current.failedAt)) {
          this.entries.set(scope, { kind: "normal", failures: 0, epoch: ++this.epoch, expires: settledAt + FAILURE_WINDOW_MS });
        }
      } else if (current?.failures === 1) {
        this.entries.set(scope, { kind: "cooling", until: settledAt + COOLDOWN_MS, epoch: ++this.epoch,
          probe: false, failure: evidence });
      } else if (current || this.entries.size < this.capacity || this.evictRecovered()) {
        this.entries.set(scope, { kind: "normal", failures: 1, epoch: current?.epoch ?? 0,
          expires: settledAt + FAILURE_WINDOW_MS, failedAt: settledAt });
      }
    } };
  }
}

interface RequestOwner {
  readonly config: Pick<OcxConfig, "codexWsSseCooldown">;
  readonly state: CodexWsSseCooldown;
  readonly generation: number;
  readonly request: CodexWsCooldownRequest;
}

const owners = new WeakMap<object, { state: CodexWsSseCooldown; generation: number }>();

function logPreference(transport: "sse" | "ws-probe", failure: SocketDeath): void {
  const selected = transport === "ws-probe" ? "ws (probe)" : "sse";
  const close = failure.closeCode !== undefined ? ` close_code=${failure.closeCode}` : "";
  console.warn(`[codex-ws-cooldown] selected=${selected} reason=pre-event-disconnect stage=${failure.stage}${close}`);
}

/** Use the live ingress config, not request-local copies used by candidate/compaction rewrites. */
export function captureCodexWsSseCooldown(config: RequestOwner["config"]): RequestOwner | null {
  if (config.codexWsSseCooldown !== true) {
    owners.delete(config);
    return null;
  }
  const generation = captureConfigGeneration();
  let bound = owners.get(config);
  if (!bound || bound.generation !== generation) {
    bound = { state: new CodexWsSseCooldown(undefined, MAX_SCOPES, logPreference), generation };
    owners.set(config, bound);
  }
  return { config, ...bound, request: bound.state.request() };
}

export type CodexWsSseCooldownCandidate = { owner: RequestOwner; account: string; route: string; caller: string };

let digestKey: Buffer | undefined;

export function selectCodexWsSseCooldown(
  candidate: CodexWsSseCooldownCandidate,
  authorization: string | undefined,
  upstreamAccount: string | undefined,
  proxy: string | undefined,
): Selection | undefined {
  const { owner, account, route, caller } = candidate;
  if (owner.config.codexWsSseCooldown !== true || owner.generation !== captureConfigGeneration()
    || owners.get(owner.config)?.state !== owner.state) return;
  if (!authorization || !upstreamAccount) return;
  // Only this fixed-size process-local digest is kept. No labels, bearer, proxy userinfo, or
  // digest ever escape as metrics, logs, disk state or a client-visible preference.
  digestKey ??= randomBytes(32);
  const scope = createHmac("sha256", digestKey)
    .update(JSON.stringify([account, route, upstreamAccount, authorization, proxy ?? null, caller])).digest("hex");
  return owner.state.select(scope, owner.request);
}

/** Existing exchange evidence. Timeouts, local cancellation and upgrade errors are not socket deaths. */
export function codexWsSseCooldownEvidence(response: Response): Evidence {
  const stage = readCodexWsStage(response);
  if (!stage?.sent) return "neutral";
  if (stage.firstResponseMs !== null || stage.relayedEvents > 0) return "response-event";
  const failure = codexWsSocketDeathStage(response);
  if (failure !== "pre-header" && failure !== "protocol-prelude") return "neutral";
  const code = stage.closeCode;
  return { stage: failure, ...(typeof code === "number" && Number.isInteger(code) && code >= 1000 && code <= 4999
    ? { closeCode: code } : {}) };
}
