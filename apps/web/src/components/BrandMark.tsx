"use client";

import React from "react";
import { cn } from "@/lib/utils";

interface BrandMarkProps {
  className?: string;
  size?: number;
}

export function BrandMark({ className, size = 34 }: BrandMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <polygon
        points="20,2 36,11 36,29 20,38 4,29 4,11"
        fill="#0D111A"
        stroke="#06B6D4"
        strokeWidth="1.6"
      />
      <polygon
        points="20,7.5 31,13.8 31,26.2 20,32.5 9,26.2 9,13.8"
        fill="none"
        stroke="#1C2536"
        strokeWidth="1.2"
      />
      <circle cx="20" cy="20" r="6" stroke="#06B6D4" strokeWidth="1.8" />
      <circle cx="20" cy="20" r="2.2" fill="#F43F5E" />
      <line x1="20" y1="7" x2="20" y2="12" stroke="#6366F1" strokeWidth="1.6" />
      <line x1="20" y1="28" x2="20" y2="33" stroke="#6366F1" strokeWidth="1.6" />
      <line x1="7" y1="20" x2="12" y2="20" stroke="#6366F1" strokeWidth="1.6" />
      <line x1="28" y1="20" x2="33" y2="20" stroke="#6366F1" strokeWidth="1.6" />
    </svg>
  );
}
