import * as React from "react";
import * as P from "@radix-ui/react-tabs";
import { cn } from "@/lib/utils";

export const Tabs = P.Root;
export const TabsContent = P.Content;

export function TabsList({ className, ...props }: React.ComponentProps<typeof P.List>) {
  return <P.List className={cn("inline-flex rounded-md border border-input p-0.5", className)} {...props} />;
}

export function TabsTrigger({ className, ...props }: React.ComponentProps<typeof P.Trigger>) {
  return (
    <P.Trigger
      className={cn("inline-flex h-6 items-center gap-1 rounded-sm px-2 text-xs font-medium text-muted-foreground hover:text-foreground data-[state=active]:bg-secondary data-[state=active]:text-foreground max-md:h-8 [&_svg]:size-3.5", className)}
      {...props}
    />
  );
}
