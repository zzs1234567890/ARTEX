"use client";

// 全局蜜罐线索总览（§38）：跨任务聚合 task_target_honeypots 四态风险，
// 支持按状态筛选与按 host/task 过滤；只读运营视图，处置（隔离/解除）仍在
// 任务详情「蜜罐线索」Tab 内完成（事务化止损）。

import * as React from "react";

import { RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon, ShieldXIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { TargetHoneypot, TargetHoneypotStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_META: Record<TargetHoneypotStatus, { label: string; className: string }> = {
  suspected: { label: "疑似蜜罐", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/40" },
  avoided: { label: "已规避", className: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/40" },
  isolated: { label: "已隔离", className: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/40" },
  resolved: { label: "已解除", className: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/40" },
};

const STATUS_ORDER: TargetHoneypotStatus[] = ["suspected", "avoided", "isolated", "resolved"];

const SOURCE_LABEL: Record<string, string> = {
  detector: "检测器",
  worker: "Worker",
  operator: "人工",
};

const SIGNAL_LABEL: Record<string, string> = {
  maze_consistency: "迷宫同源特征",
  maze_topology: "迷宫线索链",
  excessive_ease: "过度顺利",
  inconsistent_service: "跨服务矛盾",
  deception_fingerprint: "欺骗指纹",
  interaction_trap: "交互陷阱",
  malicious_file_delivery: "恶意文件投放",
  corroborated_behavior: "行为佐证",
  service_observation: "服务观察",
  operator_review: "人工复核",
};

const VERDICT_LABEL: Record<string, string> = {
  confirmed: "核验：确认",
  false_positive: "核验：误报",
  inconclusive: "核验：不确定",
};

function StatusPill({ status }: { status: TargetHoneypotStatus }) {
  const meta = STATUS_META[status] ?? { label: status, className: "" };
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium",
        meta.className,
      )}
    >
      {status === "isolated" && <ShieldXIcon className="size-3" />}
      {status === "suspected" && <ShieldAlertIcon className="size-3" />}
      {(status === "resolved" || status === "avoided") && <ShieldCheckIcon className="size-3" />}
      {meta.label}
    </span>
  );
}

function fmtTime(t?: string | null): string {
  if (!t) return "—";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? t : d.toLocaleString("zh-CN", { hour12: false });
}

function endpoint(r: TargetHoneypot): string {
  const port = r.target_port > 0 ? `:${r.target_port}` : "";
  return `${r.target_scheme}://${r.asset_id}${port}`;
}

export default function HoneypotOverviewPage() {
  const [risks, setRisks] = React.useState<TargetHoneypot[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [status, setStatus] = React.useState<string>("");
  const [query, setQuery] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const rs = await api.honeypotRisks();
      setRisks(rs);
      setLoaded(true);
    } catch {
      // Keep the last successful snapshot during transient refresh failures.
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 15000);
    return () => clearInterval(t);
  }, [load]);

  const manualRefresh = async () => {
    setRefreshing(true);
    await load();
    setRefreshing(false);
  };

  const counts = React.useMemo(() => {
    const c: Partial<Record<TargetHoneypotStatus, number>> = {};
    for (const r of risks) c[r.status] = (c[r.status] ?? 0) + 1;
    return c;
  }, [risks]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return risks.filter((r) => {
      if (status && r.status !== status) return false;
      if (!q) return true;
      return (
        String(r.asset_id).includes(q) ||
        String(r.task_id).includes(q) ||
        (SOURCE_LABEL[r.source] ?? r.source).toLowerCase().includes(q) ||
        r.signal.toLowerCase().includes(q) ||
        (r.verification_basis ?? "").toLowerCase().includes(q)
      );
    });
  }, [risks, status, query]);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2">
            <ShieldAlertIcon className="size-5 text-muted-foreground" />
            <h1 className="text-lg font-semibold">蜜罐线索</h1>
          </div>
          <p className="text-sm text-muted-foreground">
            跨任务聚合的目标蜜罐风险线索（suspected → avoided → isolated → resolved，按端点唯一）。处置（隔离 / 解除）在
            任务详情页的「蜜罐线索」Tab 内完成；这里用于全局巡检与定位。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void manualRefresh()} disabled={refreshing}>
          <RefreshCwIcon className={cn("size-4", refreshing && "animate-spin")} />
          刷新
        </Button>
      </div>

      <Card className="overflow-hidden py-0">
        <CardContent className="px-0">
          <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5">
            <button
              type="button"
              onClick={() => setStatus("")}
              className={cn(
                "inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors",
                status === ""
                  ? "border-foreground/30 bg-accent text-foreground"
                  : "border-transparent text-muted-foreground hover:bg-accent/60",
              )}
            >
              全部 <span className="tabular-nums">{risks.length}</span>
            </button>
            {STATUS_ORDER.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setStatus(s)}
                className={cn(
                  "inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors",
                  status === s
                    ? "border-foreground/30 bg-accent text-foreground"
                    : "border-transparent text-muted-foreground hover:bg-accent/60",
                )}
              >
                {STATUS_META[s].label} <span className="tabular-nums">{counts[s] ?? 0}</span>
              </button>
            ))}
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="过滤端点 / 任务 ID / 信号"
              className="ml-auto h-8 w-full max-w-xs"
            />
          </div>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>状态</TableHead>
                  <TableHead>端点</TableHead>
                  <TableHead>任务</TableHead>
                  <TableHead>信号</TableHead>
                  <TableHead>置信度</TableHead>
                  <TableHead>核验</TableHead>
                  <TableHead>最近更新</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell>
                      <StatusPill status={r.status} />
                    </TableCell>
                    <TableCell className="max-w-[260px]">
                      <code className="break-all rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {endpoint(r)}
                      </code>
                      {r.application_protocol ? (
                        <div className="mt-1 text-[11px] text-muted-foreground">{r.application_protocol}</div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <a
                        href={`/function/tasks/detail/?id=${r.task_id}`}
                        className="text-xs text-primary underline-offset-4 hover:underline"
                      >
                        #{r.task_id}
                      </a>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <span className="text-xs">{SOURCE_LABEL[r.source] ?? r.source}</span>
                        <span className="text-[11px] text-muted-foreground" title={r.signal}>
                          {SIGNAL_LABEL[r.signal] ?? r.signal}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="text-[11px]">
                        {r.confidence}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      {r.review_verdict ? (
                        <span className="text-xs">{VERDICT_LABEL[r.review_verdict] ?? r.review_verdict}</span>
                      ) : r.verification_intent_id ? (
                        <span className="text-xs text-muted-foreground">待裁决</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtTime(r.updated_at)}
                    </TableCell>
                  </TableRow>
                ))}
                {filtered.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">
                      {!loaded
                        ? "加载中…"
                        : risks.length === 0
                          ? "暂无目标蜜罐风险线索。"
                          : "没有匹配当前筛选条件的线索。"}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
