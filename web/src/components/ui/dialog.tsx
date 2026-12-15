import * as React from "react";
import * as P from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { cn } from "@/lib/utils";

export const Dialog = P.Root;
export const DialogClose = P.Close;
export const DialogTitle = ({ className, ...props }: React.ComponentProps<typeof P.Title>) => <P.Title className={cn("text-base font-semibold", className)} {...props} />;
export const DialogDescription = ({ className, ...props }: React.ComponentProps<typeof P.Description>) => <P.Description className={cn("text-sm text-muted-foreground", className)} {...props} />;

export function DialogOverlay({ className, ...props }: React.ComponentProps<typeof P.Overlay>) {
  return <P.Overlay className={cn("fixed inset-0 z-40 bg-black/50", className)} {...props} />;
}

export function DialogContent({ className, children, hideClose, ...props }: React.ComponentProps<typeof P.Content> & { hideClose?: boolean }) {
  return (
    <P.Portal>
      <DialogOverlay />
      <P.Content
        className={cn("fixed top-[12vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 rounded-lg border bg-popover p-4 text-popover-foreground shadow-xl", className)}
        {...props}
      >
        {children}
        {!hideClose && (
          <P.Close aria-label="Close" className="absolute top-2.5 right-2.5 rounded-sm p-1 text-muted-foreground hover:bg-accent hover:text-foreground">
            <X className="size-4" />
          </P.Close>
        )}
      </P.Content>
    </P.Portal>
  );
}

/** Side sheet: the same dialog primitive, docked to the right edge. */
export function SheetContent({ className, children, ...props }: React.ComponentProps<typeof P.Content>) {
  return (
    <P.Portal>
      <DialogOverlay />
      <P.Content className={cn("fixed inset-y-0 right-0 z-50 flex w-full max-w-3xl flex-col border-l bg-card text-card-foreground shadow-xl", className)} {...props}>
        {children}
      </P.Content>
    </P.Portal>
  );
}
