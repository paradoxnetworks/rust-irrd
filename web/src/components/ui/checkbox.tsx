import * as React from "react";
import * as P from "@radix-ui/react-checkbox";
import { Check } from "lucide-react";
import { cn } from "@/lib/utils";

export function Checkbox({ className, ...props }: React.ComponentProps<typeof P.Root>) {
  return (
    <P.Root className={cn("flex size-3.5 shrink-0 items-center justify-center rounded-sm border border-input data-[state=checked]:border-primary data-[state=checked]:bg-primary data-[state=checked]:text-primary-foreground", className)} {...props}>
      <P.Indicator>
        <Check className="size-3" strokeWidth={3} />
      </P.Indicator>
    </P.Root>
  );
}
