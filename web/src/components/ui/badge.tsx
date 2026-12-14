import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva("inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium", {
  variants: {
    variant: {
      paused: "bg-ink text-white",
      allowed: "border border-line bg-white text-muted",
      ran: "border border-line bg-wash text-muted",
      read: "text-faint",
    },
  },
  defaultVariants: { variant: "allowed" },
});

export function Badge({
  className,
  variant,
  ...props
}: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
