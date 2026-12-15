import * as React from "react";
import * as P from "@radix-ui/react-popover";
import { cn } from "@/lib/utils";

export const Popover = P.Root;
export const PopoverTrigger = P.Trigger;

export function PopoverContent({ className, align = "start", ...props }: React.ComponentProps<typeof P.Content>) {
  return (
    <P.Portal>
      <P.Content align={align} sideOffset={4} className={cn("z-50 rounded-md border bg-popover p-2 text-popover-foreground shadow-lg", className)} {...props} />
    </P.Portal>
  );
}
