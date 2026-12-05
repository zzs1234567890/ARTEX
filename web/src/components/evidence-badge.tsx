"use client";

import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

// EvidenceBadge 渲染 v7 的 Finding 证据分级(借鉴 evo 三级制,规划 §33.3):
//   remote-confirmed → 远端实证:有流量证据绑定且证据链可复核,可信度最高;
//   local-verified   → 本地验证:报告里含本地实测效果(命令输出/状态码等),
//                      但没有绑定流量快照;
//   self-claimed     → 自述待证:只有 worker 的口头主张,未经验证。
// 语义来自 db.GradeEvidenceLevel(RecordFindingTx 按 traffic 引用数与报告
// 证据自动判级,旧数据确定性回填)。缺省/未知值不渲染——不老老实实说
// "未分级",直接不显示,避免列表被无意义徽标淹没。
const LEVELS: Record<string, { label: string; variant: "default" | "secondary" | "outline"; hint: string }> = {
  "remote-confirmed": {
    label: "远端实证",
    variant: "default",
    hint: "已绑定流量证据快照,证据链可在流量面板复核,可信度最高。",
  },
  "local-verified": {
    label: "本地验证",
    variant: "secondary",
    hint: "报告含本地实测效果(响应/状态码等),但没有绑定流量快照。",
  },
  "self-claimed": {
    label: "自述待证",
    variant: "outline",
    hint: "仅 worker 口头主张,未经任何验证——利用前先复测。",
  },
};

export function EvidenceBadge({ level }: { level?: string }) {
  const meta = level ? LEVELS[level] : undefined;
  if (!meta) return null;

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Badge
          variant={meta.variant}
          className="cursor-pointer text-[10px]"
          title={`证据分级：${meta.label} · 点击说明`}
        >
          {meta.label}
        </Badge>
      </PopoverTrigger>
      <PopoverContent className="w-80 max-w-[90vw]" align="start">
        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-medium">证据分级</span>
            <code className="rounded bg-muted px-1 py-0.5 font-mono text-[10px]">{level}</code>
          </div>
          <p className="text-muted-foreground text-xs">{meta.hint}</p>
          <div className="text-muted-foreground flex flex-col gap-1 text-xs">
            <span>
              <Badge variant="default" className="mr-1.5 text-[10px]">
                远端实证
              </Badge>
              流量证据绑定,可在流量面板逐条复核。
            </span>
            <span>
              <Badge variant="secondary" className="mr-1.5 text-[10px]">
                本地验证
              </Badge>
              有本地实测效果,缺流量快照。
            </span>
            <span>
              <Badge variant="outline" className="mr-1.5 text-[10px]">
                自述待证
              </Badge>
              只有主张没有验证,先疑伪证据。
            </span>
          </div>
          <p className="text-muted-foreground text-xs">
            分级由 report_finding 写回时自动判定(流量引用数 + 报告证据形态),无需人工设置;复测成功会提升等级。
          </p>
        </div>
      </PopoverContent>
    </Popover>
  );
}
