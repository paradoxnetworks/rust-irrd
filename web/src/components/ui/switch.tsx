import * as React from "react";
import * as P from "@radix-ui/react-switch";
import { cn } from "@/lib/utils";

export function Switch({ className, ...props }: React.ComponentProps<typeof P.Root>) {
  return (
    <P.Root
      className={cn("inline-flex h-4 w-7 shrink-0 items-center rounded-full border border-input bg-muted transition-colors data-[state=checked]:border-primary data-[state=checked]:bg-primary", className)}
      {...props}
    >
      <P.Thumb className="block size-3 translate-x-px rounded-full bg-foreground transition-transform data-[state=checked]:translate-x-[13px] data-[state=checked]:bg-primary-foreground" />
    </P.Root>
  );
}
