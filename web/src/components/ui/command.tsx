import * as React from "react";
import { Command as C } from "cmdk";
import { Search } from "lucide-react";
import { cn } from "@/lib/utils";

export function Command({ className, ...props }: React.ComponentProps<typeof C>) {
  return <C className={cn("flex flex-col overflow-hidden", className)} {...props} />;
}

export function CommandInput({ className, ...props }: React.ComponentProps<typeof C.Input>) {
  return (
    <div className="flex items-center gap-2 border-b px-3">
      <Search className="size-4 shrink-0 text-muted-foreground" />
      <C.Input className={cn("h-11 w-full bg-transparent text-base outline-none placeholder:text-muted-foreground", className)} {...props} />
    </div>
  );
}

export const CommandList = ({ className, ...props }: React.ComponentProps<typeof C.List>) => <C.List className={cn("max-h-[50vh] overflow-y-auto p-1", className)} {...props} />;
export const CommandEmpty = (props: React.ComponentProps<typeof C.Empty>) => <C.Empty className="px-3 py-6 text-center text-sm text-muted-foreground" {...props} />;
export const CommandGroup = ({ className, ...props }: React.ComponentProps<typeof C.Group>) => (
  <C.Group className={cn("[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-muted-foreground", className)} {...props} />
);
export const CommandItem = ({ className, ...props }: React.ComponentProps<typeof C.Item>) => (
  <C.Item className={cn("flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm data-[selected=true]:bg-accent [&_svg]:size-3.5 [&_svg]:text-muted-foreground", className)} {...props} />
);
