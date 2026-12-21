import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Continuous Compliance Guardian",
  description: "Sandbox compliance findings and Cedar-governed remediation evidence",
  // Emits <meta name="referrer">; the Referrer-Policy response header is still
  // required at the host (see README).
  referrer: "no-referrer",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
