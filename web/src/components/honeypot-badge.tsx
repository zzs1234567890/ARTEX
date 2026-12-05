"use client";

import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

// HoneypotBadge renders the anti-honeypot P1 mark when an asset's extra JSONB
// carries a honeypot_score written by the enrich/honeydetect pipeline. The
// score is normalized to 0-1 (planning doc §14: per-field maxima summed, capped):
//   score ≥ 0.75 → block level (the intent asset gate refuses to bind this
//                  asset — shown in destructive red),
//   score ≥ 0.40 → suspect mark (read-only recheck advised; outline).
// Below 0.40 (only weak/generic word hits) renders nothing — evidence stays in
// the asset detail, the UI doesn't cry wolf.
//
// Clicking the badge opens a popover listing the per-signature evidence
// (extra.honeypot_evidence: sig/product/field/weight/snippet written by the
// detector) — that detail is what an operator needs to judge a false positive
// (运营手册 §4: 误报时对照证据清 extra 键或改签名库).
const BLOCK = 0.75;
const MARK = 0.4;

interface HoneypotMatch {
  sig?: string;
  product?: string;
  field?: string;
  weight?: number;
  snippet?: string;
}

export function HoneypotBadge({ extra }: { extra?: Record<string, unknown> }) {
  const raw = extra?.["honeypot_score"];
  const score = typeof raw === "number" ? raw : 0;
  if (score < MARK) return null;
  const blocked = score >= BLOCK;
  const at = typeof extra?.["honeypot_at"] === "string" ? (extra["honeypot_at"] as string) : "";
  const evidence = Array.isArray(extra?.["honeypot_evidence"])
    ? (extra["honeypot_evidence"] as HoneypotMatch[]).filter((m) => m && typeof m === "object")
    : [];

  const badge = (
    <Badge
      variant={blocked ? "destructive" : "outline"}
      className="cursor-pointer text-[10px]"
      title={`蜜罐嫌疑：静态签名得分 ${score.toFixed(2)}${blocked ? "（封锁级：资产闸门已拦截，只登记不深入）" : "（可疑：建议只读复核）"}${at ? " @ " + at : ""} · 点击查看证据明细`}
    >
      蜜罐 {score.toFixed(2)}
    </Badge>
  );

  if (evidence.length === 0) return badge;

  return (
    <Popover>
      <PopoverTrigger asChild>{badge}</PopoverTrigger>
      <PopoverContent className="w-96 max-w-[90vw]" align="start">
        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium">蜜罐证据明细</span>
            <span className="text-muted-foreground text-xs tabular-nums">
              得分 {score.toFixed(2)} · {evidence.length} 条签名命中
            </span>
          </div>
          {at && <p className="text-muted-foreground text-xs">检出时间：{at}</p>}
          <p className="text-muted-foreground text-xs">
            {blocked
              ? "封锁级：任务资产闸门拒绝绑定此资产（只登记不深入）。"
              : "可疑级：建议只读复核，未拦截绑定。"}
          </p>
          <div className="flex max-h-64 flex-col gap-2 overflow-y-auto">
            {evidence.map((m, i) => (
              <div key={i} className="rounded-md border p-2">
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span className="font-medium">{m.product || "?"}</span>
                  <code className="rounded bg-muted px-1 py-0.5 font-mono text-[10px]">{m.sig || "?"}</code>
                  <span className="text-muted-foreground text-[10px]">字段 {m.field || "?"}</span>
                  <span className="text-muted-foreground text-[10px] tabular-nums">权重 {m.weight?.toFixed(2) ?? "?"}</span>
                </div>
                {m.snippet && (
                  <p className="mt-1 line-clamp-3 break-all font-mono text-[10px] text-muted-foreground">
                    {m.snippet}
                  </p>
                )}
              </div>
            ))}
          </div>
          <p className="text-muted-foreground text-xs">
            误报处理：对照上面的命中内容，若属误判可清掉资产 extra 的 honeypot_* 键，或调整签名库
            data/signatures/honeypot.json（热更，无需重启）。
          </p>
        </div>
      </PopoverContent>
    </Popover>
  );
}
