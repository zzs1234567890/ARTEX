"use client";

// §37.1 任务级目标蜜罐风险线索页：状态机四态 suspected→avoided→isolated→resolved
// 的查询与人工处置入口。自动止损（事务化隔离）在后端完成；这里的「隔离」是
// operator 手动触发同一事务化路径，「解除」只禁用自身拦截规则、不复活 intent。

import * as React from "react";

import { ChevronRightIcon, PlusIcon, ShieldAlertIcon, ShieldCheckIcon, ShieldXIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Asset, TargetHoneypot, TargetHoneypotStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_META: Record<
  TargetHoneypotStatus,
  { label: string; className: string }
> = {
  suspected: { label: "疑似蜜罐", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/40" },
  avoided: { label: "已规避", className: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/40" },
  isolated: { label: "已隔离", className: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/40" },
  resolved: { label: "已解除", className: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/40" },
};

const SOURCE_LABEL: Record<string, string> = {
  detector: "检测器",
  worker: "Worker",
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
  return Number.isNaN(d.getTime()) ? t : d.toLocaleString("zh-CN");
}

function endpoint(r: TargetHoneypot): string {
  const port = r.target_port > 0 ? `:${r.target_port}` : "";
  return `${r.target_scheme}://${r.asset_id}${port}`;
}

function Row({
  r,
  taskId,
  onChanged,
}: {
  r: TargetHoneypot;
  taskId: string;
  onChanged: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [isolateOpen, setIsolateOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const doIsolate = async () => {
    setBusy(true);
    try {
      await api.isolateTargetHoneypot(taskId, r.id);
      toast.success(`风险 #${r.id} 已事务化隔离（生成拦截规则并固化为 isolated）`);
      setIsolateOpen(false);
      onChanged();
    } catch (e) {
      toast.error("隔离失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const doResolve = async () => {
    setBusy(true);
    try {
      await api.resolveTargetHoneypot(taskId, r.id);
      toast.success(`风险 #${r.id} 已解除（拦截规则已禁用；被阻断的意图不会自动复活）`);
      onChanged();
    } catch (e) {
      toast.error("解除失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const actionable = r.status === "suspected" || r.status === "isolated";

  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full items-center gap-3 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusPill status={r.status} />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <code className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                {endpoint(r)}
              </code>
              {r.application_protocol && (
                <Badge variant="outline" className="shrink-0">
                  {r.application_protocol}
                </Badge>
              )}
              {r.review_verdict && (
                <span className="shrink-0 text-xs text-muted-foreground">
                  {VERDICT_LABEL[r.review_verdict] ?? r.review_verdict}
                </span>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground" title={r.signal}>
              {SOURCE_LABEL[r.source] ?? r.source} · {SIGNAL_LABEL[r.signal] ?? r.signal}
            </span>
          </div>
        </button>
        <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
          首次信号 {fmtTime(r.created_at)}
        </span>
        {r.status === "suspected" && (
          <Button size="sm" variant="destructive" disabled={busy} onClick={() => setIsolateOpen(true)}>
            隔离
          </Button>
        )}
        {r.status === "isolated" && (
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void doResolve()}>
            解除
          </Button>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11 text-xs text-muted-foreground">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5">
            <dt className="font-medium">信号来源</dt>
            <dd>{SOURCE_LABEL[r.source] ?? r.source}</dd>
            <dt className="font-medium">置信度</dt>
            <dd>{r.confidence}</dd>
            <dt className="font-medium">信号详情</dt>
            <dd className="whitespace-pre-wrap break-all">
              {SIGNAL_LABEL[r.signal] ? `${SIGNAL_LABEL[r.signal]}（${r.signal}）` : r.signal}
            </dd>
            <dt className="font-medium">处置依据</dt>
            <dd className="whitespace-pre-wrap break-all">{r.verification_basis || "—"}</dd>
            <dt className="font-medium">拦截规则</dt>
            <dd>{r.block_rule_id ? `规则 #${r.block_rule_id}` : "无"}</dd>
            <dt className="font-medium">核验子意图</dt>
            <dd>
              {r.verification_intent_id
                ? `#${r.verification_intent_id}${r.reviewed_at ? ` · 裁决于 ${fmtTime(r.reviewed_at)}` : " · 待裁决"}`
                : "未派发"}
            </dd>
            <dt className="font-medium">时间线</dt>
            <dd>
              登记 {fmtTime(r.created_at)}
              {r.avoided_at && ` · 规避 ${fmtTime(r.avoided_at)}`}
              {r.isolated_at && ` · 隔离 ${fmtTime(r.isolated_at)}`}
              {r.resolved_at && ` · 解除 ${fmtTime(r.resolved_at)}`}
            </dd>
          </dl>
        </div>
      )}
      <AlertDialog open={isolateOpen} onOpenChange={setIsolateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>隔离该端点（{endpoint(r)}）？</AlertDialogTitle>
            <AlertDialogDescription>
              将走事务化止损：生成蜜罐阻断规则、状态固化为 isolated 并写入审计，任一步失败整笔回滚。操作不可自动撤销，之后只能「解除」（禁用规则）。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void doIsolate()} disabled={busy}>
              确认隔离
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// AddLeadDialog 人工登记一条蜜罐线索（operator / operator_review 固定标签；
// 端点按 (asset, scheme, port) 唯一，重复登记合并为佐证、不覆盖已处置状态）。
function AddLeadDialog({
  taskId,
  open,
  onOpenChange,
  onCreated,
}: {
  taskId: string;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onCreated: () => void;
}) {
  const [assets, setAssets] = React.useState<Asset[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [assetId, setAssetId] = React.useState("");
  const [scheme, setScheme] = React.useState("http");
  const [port, setPort] = React.useState("");
  const [confidence, setConfidence] = React.useState("medium");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    let active = true;
    setLoading(true);
    api
      .taskAssets(taskId, "", 200, 0)
      .then((r) => {
        if (active) setAssets(r.assets);
      })
      .catch(() => {
        // Keep the dialog usable; the empty state tells the user there are no assets.
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, taskId]);

  const onPickAsset = (id: string) => {
    setAssetId(id);
    const a = assets.find((x) => String(x.id) === id);
    if (a?.port) setPort(String(a.port));
  };

  const submit = async () => {
    const id = Number(assetId);
    const p = Number(port);
    if (!id) {
      toast.error("请选择任务资产");
      return;
    }
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      toast.error("端口需为 1-65535 的整数");
      return;
    }
    setBusy(true);
    try {
      const res = await api.createTargetHoneypot(taskId, {
        asset_id: id,
        target_scheme: scheme,
        target_port: p,
        confidence,
      });
      toast.success(
        `线索已登记（${res.risk.status}）${res.changed ? "" : " · 该端点已存在，已合并为佐证"}`,
      );
      setAssetId("");
      setPort("");
      onOpenChange(false);
      onCreated();
    } catch (e) {
      toast.error("登记失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>手动登记蜜罐线索</DialogTitle>
          <DialogDescription>
            以人工观测（operator / operator_review）记入该任务的目标蜜罐风险。只接受固定标签与精确端点；同一端点重复登记会合并为佐证，不会覆盖已处置行。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label>任务资产</Label>
            <Select value={assetId} onValueChange={onPickAsset}>
              <SelectTrigger>
                <SelectValue
                  placeholder={loading ? "加载中…" : assets.length ? "选择端点所属资产" : "该任务暂无可选资产"}
                />
              </SelectTrigger>
              <SelectContent>
                {assets.map((a) => (
                  <SelectItem key={a.id} value={String(a.id)}>
                    {a.url || a.domain || a.ip || `资产 #${a.id}`}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="grid gap-1.5">
              <Label>协议</Label>
              <Select value={scheme} onValueChange={setScheme}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="http">http</SelectItem>
                  <SelectItem value="https">https</SelectItem>
                  <SelectItem value="tcp">tcp</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="hp-port">端口</Label>
              <Input
                id="hp-port"
                inputMode="numeric"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="如 8080"
              />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label>置信度</Label>
            <Select value={confidence} onValueChange={setConfidence}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="low">low</SelectItem>
                <SelectItem value="medium">medium</SelectItem>
                <SelectItem value="high">high</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={busy || loading}>
            登记
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function HoneypotTab({ taskId }: { taskId: string }) {
  const [risks, setRisks] = React.useState<TargetHoneypot[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [addOpen, setAddOpen] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .targetHoneypots(taskId)
      .then((rs) => {
        setRisks(rs);
        setLoaded(true);
      })
      .catch(() => {
        // Keep the last successful snapshot during transient refresh failures.
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const counts = React.useMemo(() => {
    const c: Partial<Record<TargetHoneypotStatus, number>> = {};
    for (const r of risks) c[r.status] = (c[r.status] ?? 0) + 1;
    return c;
  }, [risks]);

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center gap-3 border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">
            目标蜜罐风险 · 共 {risks.length} 条
            {counts.suspected ? ` · 疑似 ${counts.suspected}` : ""}
            {counts.avoided ? ` · 已规避 ${counts.avoided}` : ""}
            {counts.isolated ? ` · 已隔离 ${counts.isolated}` : ""}
            {counts.resolved ? ` · 已解除 ${counts.resolved}` : ""}
          </span>
          <span className="hidden shrink-0 sm:inline">
            按端点唯一；跨观测权重和 ≥3 才进入处置，人工隔离走事务化止损
          </span>
          <Button size="sm" variant="outline" className="shrink-0" onClick={() => setAddOpen(true)}>
            <PlusIcon className="size-3.5" />
            登记线索
          </Button>
        </div>
        {risks.map((r) => (
          <Row key={r.id} r={r} taskId={taskId} onChanged={load} />
        ))}
        {risks.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">
            {loaded ? "本任务暂无目标蜜罐风险线索。" : "加载中…"}
          </p>
        )}
      </CardContent>
      <AddLeadDialog taskId={taskId} open={addOpen} onOpenChange={setAddOpen} onCreated={load} />
    </Card>
  );
}
