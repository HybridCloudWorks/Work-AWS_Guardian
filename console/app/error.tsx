"use client";

// Error boundary for the route. It deliberately renders a fixed message and
// never the error text, which could contain server- or attacker-influenced
// content.
export default function ErrorBoundary({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <main>
      <h1>Something went wrong</h1>
      <p role="alert">The console hit an unexpected error. No changes were made.</p>
      <button type="button" onClick={() => reset()}>Try again</button>
    </main>
  );
}
