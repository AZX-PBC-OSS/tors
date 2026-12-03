import {
  unfoldSpans,
  type FoldedText,
  type SpanInput,
} from "../src/index.js";

declare const folded: FoldedText;

/** The shape a compiled redactor reports, without built-in spans' `type` field. */
interface CompiledSpan {
  readonly rule: string;
  readonly label: string;
  readonly start: number;
  readonly end: number;
}

declare const compiled: CompiledSpan;

// External interfaces and inline metadata-bearing objects are both valid inputs.
const input: SpanInput = compiled;
unfoldSpans(folded, [input]);
unfoldSpans(folded, [compiled]);
unfoldSpans(folded, [{ rule: "credential", label: "secret", start: 1, end: 2 }]);
unfoldSpans(folded, [{ type: "aws_access_key", start: 1, end: 2 }]);
unfoldSpans(folded, [[0, 1]]);
unfoldSpans(folded, [{ type: "aws_access_key", start: 1, end: 2 }, [0, 1]]);
