import { Badge } from "@/components/ui/badge";

// HoneypotBadge renders the anti-honeypot P1 mark when an asset's extra JSONB
// carries a honeypot_score written by the enrich/honeydetect pipeline:
//   score ≥ 3 → block level (multi-signal; the intent asset gate refuses to
//               bind this asset — shown in destructive red),
//   score ≥ 1 → suspect mark (read-only recheck advised; outline).
// Below 1 (only weak/generic word hits) renders nothing — evidence stays in the
// asset detail, the UI doesn't cry wolf.
export function HoneypotBadge({ extra }: { extra?: Record<string, unknown> }) {
  const raw = extra?.["honeypot_score"];
  const score = typeof raw === "number" ? raw : 0;
  if (score < 1) return null;
  const blocked = score >= 3;
  const at = typeof extra?.["honeypot_at"] === "string" ? (extra["honeypot_at"] as string) : "";
  return (
    <Badge
      variant={blocked ? "destructive" : "outline"}
      className="text-[10px]"
      title={`蜜罐嫌疑：静态签名得分 ${score}${blocked ? "（封锁级：资产闸门已拦截，只登记不深入）" : "（可疑：建议只读复核）"}${at ? " @ " + at : ""}`}
    >
      蜜罐 {score}
    </Badge>
  );
}
