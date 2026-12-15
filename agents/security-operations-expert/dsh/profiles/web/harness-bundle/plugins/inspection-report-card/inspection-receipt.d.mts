export function decodeInspectionReceipt(value: unknown): any

type InspectionRequestError = {
  message?: unknown
  cause?: { name?: unknown; code?: unknown }
  status?: unknown
  receipt?: { error?: unknown }
}
export function inspectionRequestErrorText(connection: string, operation: string, args: Record<string, unknown>, error: InspectionRequestError): string
