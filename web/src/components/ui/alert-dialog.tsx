import * as React from "react";
import * as P from "@radix-ui/react-alert-dialog";
import { cn } from "@/lib/utils";
import { buttonVariants } from "./button";

export const AlertDialog = P.Root;

export function AlertDialogContent({ className, ...props }: React.ComponentProps<typeof P.Content>) {
  return (
    <P.Portal>
      <P.Overlay className="fixed inset-0 z-40 bg-black/50" />
      <P.Content className={cn("fixed top-[20vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-md -translate-x-1/2 rounded-lg border bg-popover p-4 text-popover-foreground shadow-xl", className)} {...props} />
    </P.Portal>
  );
}
export const AlertDialogTitle = ({ className, ...props }: React.ComponentProps<typeof P.Title>) => <P.Title className={cn("text-base font-semibold", className)} {...props} />;
export const AlertDialogDescription = ({ className, ...props }: React.ComponentProps<typeof P.Description>) => <P.Description className={cn("mt-2 text-sm text-muted-foreground", className)} {...props} />;
export const AlertDialogCancel = ({ className, ...props }: React.ComponentProps<typeof P.Cancel>) => <P.Cancel className={cn(buttonVariants({ variant: "outline" }), className)} {...props} />;
export const AlertDialogAction = ({ className, ...props }: React.ComponentProps<typeof P.Action>) => <P.Action className={cn(buttonVariants({ variant: "destructive" }), className)} {...props} />;
