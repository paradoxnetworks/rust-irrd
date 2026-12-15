import * as React from "react";
import * as P from "@radix-ui/react-tooltip";
import { cn } from "@/lib/utils";

export const TooltipProvider = P.Provider;

export function Tooltip({ content, children, side, className }: { content: React.ReactNode; children: React.ReactNode; side?: "top" | "right" | "bottom" | "left"; className?: string }) {
  return (
    <P.Root>
      <P.Trigger asChild>{children}</P.Trigger>
      <P.Portal>
        <P.Content side={side} sideOffset={5} className={cn("z-50 max-w-80 rounded-md border bg-popover px-2 py-1 text-xs text-popover-foreground shadow-md", className)}>
          {content}
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}
