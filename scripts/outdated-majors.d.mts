export function majorOf(version: unknown): number | null;
export function outdatedMajors(
  report: Record<string, unknown>,
): { name: string; current: string; latest: string }[];
export function evaluate(
  result: { status: number | null; stdout: string; stderr?: string; error?: Error | undefined },
  options: { strict: boolean; github: boolean },
): { code: number; lines: string[] };
