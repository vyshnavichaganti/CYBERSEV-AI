import type { Metadata } from "next";
import React from "react";
import { AuthProvider } from "@/components/auth/AuthProvider";
import "./globals.css";

export const metadata: Metadata = {
  title: "CYBERSEV-AI | Vulnerability Management & Risk Prioritization",
  description:
    "AI Cyber Threat Severity Prediction, Threat Intelligence Enrichment, and Contextual Risk Prioritization Platform.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col font-sans">
        <AuthProvider>{children}</AuthProvider>
      </body>
    </html>
  );
}
