"use client";

import * as React from "react";

import { RadarIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

// HoneyProbeButton 手动触发一次资产的蜜罐探测（反蜜罐 P1 §19）：URL 资产排队
// HTTP 抓取（抓取结果自动过蜜罐检测引擎），域名资产排队 DNS 解析。探测是异步
// 的——结果经 enrich 正常回流到资产 extra，所以排队成功后延迟刷新一次列表，
// 让徽章和证据跟着更新。
export function HoneyProbeButton({
  id,
  onQueued,
  className,
}: {
  id: number;
  onQueued?: () => void;
  className?: string;
}) {
  const [pending, setPending] = React.useState(false);

  const probe = async () => {
    setPending(true);
    try {
      const r = await api.honeyProbe(id);
      if (r.queued === "http") {
        toast.success(`探测已排队（HTTP）${r.url ? `：${r.url}` : ""}`);
      } else {
        toast.success(`探测已排队（DNS）${r.host ? `：${r.host}` : ""}`);
      }
      // 抓取 + 检测通常几秒内完成；延迟刷新一次让新评分/证据落表后再拉列表。
      setTimeout(() => onQueued?.(), 8000);
    } catch (e) {
      toast.error("探测失败：" + String((e as Error)?.message ?? e));
    } finally {
      setPending(false);
    }
  };

  return (
    <Button
      variant="ghost"
      size="icon-sm"
      className={className}
      onClick={probe}
      disabled={pending}
      aria-label="蜜罐探测"
      title="蜜罐探测：重新抓取此资产并检测蜜罐特征（URL 资产走 HTTP，域名资产走 DNS）"
    >
      <RadarIcon className={pending ? "animate-pulse" : undefined} />
    </Button>
  );
}
