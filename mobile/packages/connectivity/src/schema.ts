import schemaJson from './schema/inner-message-v1.json';

export type KindDirection = 'both' | 'm2p' | 'p2m';
export type FieldType = 'uint' | 'string' | 'bool' | 'enum' | 'object' | 'array' | 'stringArray';

export interface FieldSpec {
  readonly name: string;
  readonly type: FieldType;
  readonly required: boolean;
  readonly maxStringBytes?: number;
  readonly maxItems?: number;
  readonly values?: readonly string[];
}
export interface KindSpec {
  readonly kind: string;
  readonly direction: KindDirection;
  readonly specified: boolean;
  readonly fields: readonly FieldSpec[];
}
export interface SchemaLimits {
  readonly maxSafeInteger: number;
  readonly maxKindLength: number;
  readonly maxCorrLength: number;
  readonly maxStringBytes: number;
  readonly maxPropertyNameBytes: number;
  readonly maxObjectProperties: number;
  readonly maxJsonDepth: number;
  readonly maxArrayItems: number;
}
export interface MessageSchema {
  readonly limits: SchemaLimits;
  readonly kinds: ReadonlyMap<string, KindSpec>;
}

const FIELD_TYPES: readonly string[] = ['uint', 'string', 'bool', 'enum', 'object', 'array', 'stringArray'];
const DIRECTIONS: readonly string[] = ['both', 'm2p', 'p2m'];

/** Builds the typed schema from the shared JSON document. Throws on a malformed document (a build-time error, not a peer error). */
export function parseSchema(doc: unknown): MessageSchema {
  const root = doc as {limits: SchemaLimits; kinds: Record<string, {direction: string; specified: boolean; body: Record<string, Record<string, unknown>>}>};
  const kinds = new Map<string, KindSpec>();
  for (const [kind, k] of Object.entries(root.kinds)) {
    if (!DIRECTIONS.includes(k.direction)) throw new Error(`kind ${kind}: unknown direction`);
    const fields: FieldSpec[] = Object.entries(k.body).map(([name, f]) => {
      if (!FIELD_TYPES.includes(f.type as string)) throw new Error(`kind ${kind}.${name}: unknown type`);
      return {
        name,
        type: f.type as FieldType,
        required: f.required === true,
        ...(typeof f.maxStringBytes === 'number' ? {maxStringBytes: f.maxStringBytes} : {}),
        ...(typeof f.maxItems === 'number' ? {maxItems: f.maxItems} : {}),
        ...(Array.isArray(f.values) ? {values: f.values as string[]} : {}),
      };
    });
    kinds.set(kind, {kind, direction: k.direction as KindDirection, specified: k.specified === true, fields});
  }
  return {limits: root.limits, kinds};
}

export const defaultSchema: MessageSchema = parseSchema(schemaJson);
