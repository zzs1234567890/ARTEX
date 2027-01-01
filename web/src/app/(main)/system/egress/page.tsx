"use client";

// 出站违规总览页（v9 出站闸口 / 蜜罐特征规则 / DNS 隧道签名）
// enforce 观察期运营入口：按 host+mode 聚合 intercept_pending 的 v9 三表审计，
// 展示类型、次数、涉及任务与当前白名单状态，并对单个 host 提供「一键加白」
// （POST /api/egress/allowlist → 追加 egress_allow_hosts 并热重建策略）。

import * as React from "react";

import { RefreshCwIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { EgressViolation } from "@/lib/types";
import { cn } from "@/lib/utils";

const KIND_META: Record<string, { label: string; className: string }> = {
  gate: { label: "出站闸口", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/40" },
  honeypot: { label: "蜜罐规则", className: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/40" },
  dns_tunnel: { label: "DNS 隧道", className: "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/40" },
};

const MODE_META: Record<string, { label: string; className: string }> = {
  enforce: { label: "enforce", className: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/40" },
  observe: { label: "observe", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/40" },
  off: { label: "off", className: "text-muted-foreground" },
};

function fmtTime(t?: string | null): string {
  if (!t) return "—";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? t : d.toLocaleString("zh-CN", { hour12: false });
}

function KindBadge({ kind }: { kind: string }) {
  const meta = KIND_META[kind] ?? { label: kind, className: "" };
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-medium",
        meta.className,
      )}
    >
      {meta.label}
    </span>
  );
}

export default function EgressViolationsPage() {
  const [rows, setRows] = React.useState<EgressViolation[]>([]);
  const [mode, setMode] = React.useState<string>("");
  const [loaded, setLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [pending, setPending] = React.useState<EgressViolation | null>(null);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [vs, st] = await Promise.all([api.egressViolations(), api.settings()]);
      setRows(vs);
      setMode(st.egress_allow_mode ?? "off");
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

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (r) =>
        r.host.toLowerCase().includes(q) ||
        r.kinds.some((k) => (KIND_META[k]?.label ?? k).includes(q)) ||
        r.task_ids.some((t) => t.includes(q)),
    );
  }, [rows, query]);

  const stats = React.useMemo(() => {
    let hits = 0;
    let honeypot = 0;
    let unlisted = 0;
    for (const r of rows) {
      hits += r.count;
      if (r.honeypot) honeypot++;
      if (r.host && !r.in_allowlist) unlisted++;
    }
    return { hits, honeypot, unlisted };
  }, [rows]);

  const doAllow = async () => {
    if (!pending) return;
    setBusy(true);
    try {
      const res = await api.allowEgressHost(pending.host);
      toast.success(
        res.already ? `${pending.host} 已在白名单中` : `已加白 ${pending.host}，出站闸口已热重建（立即生效）`,
      );
      setPending(null);
      await load();
    } catch (e) {
      toast.error("加白失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const modeMeta = MODE_META[mode] ?? { label: mode || "—", className: "text-muted-foreground" };

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2">
            <ShieldAlertIcon className="size-5 text-muted-foreground" />
            <h1 className="text-lg font-semibold">出站违规</h1>
            <span
              className={cn(
                "inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium",
                modeMeta.className,
              )}
            >
              当前模式 {modeMeta.label}
            </span>
          </div>
          <p className="text-sm text-muted-foreground">
            v9 出站闸口、蜜罐特征规则与 DNS 隧道签名的命中记录（按 host + 模式聚合）。观察期用于判断误报；确认是工具源
            （pip / npm / git 等）后可用「加白」让该 host 立即放行。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void manualRefresh()} disabled={refreshing}>
          <RefreshCwIcon className={cn("size-4", refreshing && "animate-spin")} />
          刷新
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border bg-muted/20 px-3 py-2">
          <div className="text-xs text-muted-foreground">违规组数（host+模式）</div>
          <div className="mt-0.5 text-lg font-semibold tabular-nums">{rows.length}</div>
        </div>
        <div className="rounded-lg border bg-muted/20 px-3 py-2">
          <div className="text-xs text-muted-foreground">累计命中次数</div>
          <div className="mt-0.5 text-lg font-semibold tabular-nums">{stats.hits}</div>
        </div>
        <div className="rounded-lg border bg-muted/20 px-3 py-2">
          <div className="text-xs text-muted-foreground">蜜罐规则命中组</div>
          <div className="mt-0.5 text-lg font-semibold tabular-nums">{stats.honeypot}</div>
        </div>
        <div className="rounded-lg border bg-muted/20 px-3 py-2">
          <div className="text-xs text-muted-foreground">未加白 host 组</div>
          <div className="mt-0.5 text-lg font-semibold tabular-nums">{stats.unlisted}</div>
        </div>
      </div>

      <Card className="overflow-hidden py-0">
        <CardContent className="px-0">
          <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2">
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="过滤 host / 类型 / 任务 ID"
              className="h-8 w-full max-w-xs"
            />
            <span className="text-xs text-muted-foreground">
              共 {filtered.length} 组{query ? `（从 ${rows.length} 组中过滤）` : ""}；每 15 秒自动刷新
            </span>
          </div>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Host</TableHead>
                  <TableHead>类型</TableHead>
                  <TableHead>模式</TableHead>
                  <TableHead className="text-right">次数</TableHead>
                  <TableHead>最近命中</TableHead>
                  <TableHead>涉及任务</TableHead>
                  <TableHead>白名单</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((r) => (
                  <TableRow key={`${r.host}|${r.mode}`}>
                    <TableCell className="max-w-[280px]">
                      {r.host ? (
                        <code className="break-all rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{r.host}</code>
                      ) : (
                        <span className="text-xs text-muted-foreground">（无 host，脚本签名）</span>
                      )}
                      {r.rule_id ? (
                        <div className="mt-1 text-[11px] text-muted-foreground">命中规则 {r.rule_id}</div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {r.kinds.map((k) => (
                          <KindBadge key={k} kind={k} />
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="font-mono text-[11px]">
                        {r.mode || "—"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{r.count}</TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{fmtTime(r.last_at)}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {r.task_ids.length === 0 ? (
                          <span className="text-xs text-muted-foreground">全局路径</span>
                        ) : (
                          r.task_ids.map((tid) => (
                            <a
                              key={tid}
                              href={`/function/tasks/detail/?id=${encodeURIComponent(tid)}`}
                              className="text-xs text-primary underline-offset-4 hover:underline"
                            >
                              #{tid}
                            </a>
                          ))
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      {r.host === "" ? (
                        <span className="text-xs text-muted-foreground">—</span>
                      ) : r.in_allowlist ? (
                        <Badge variant="secondary" className="text-[11px]">
                          已在白名单
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-[11px] text-muted-foreground">
                          名单外
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {r.host && !r.in_allowlist ? (
                        <Button size="sm" variant="outline" onClick={() => setPending(r)}>
                          加白
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
                {filtered.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={8} className="py-10 text-center text-sm text-muted-foreground">
                      {!loaded ? "加载中…" : query ? "没有匹配的违规记录。" : "暂无出站违规记录。"}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      <AlertDialog open={!!pending} onOpenChange={(o) => !o && setPending(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>将 {pending?.host} 加入工具源白名单？</AlertDialogTitle>
            <AlertDialogDescription>
              {pending?.honeypot
                ? "该 host 命中蜜罐特征规则：加入白名单后它会同时获得蜜罐规则豁免（工具源豁免优先于规则拦截）。仅在确认它是 pip / npm / git 等基础设施误报时才继续。"
                : "该 host 将追加到 egress_allow_hosts（工具源白名单），出站闸口立即热重建、对后续所有任务生效，无需重启。若它其实是任务目标，请改用任务资产维护而不是加白。"}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void doAllow()} disabled={busy}>
              确认加白
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
