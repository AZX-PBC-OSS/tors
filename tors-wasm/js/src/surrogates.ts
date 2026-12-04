/**
 * The lone-surrogate half of the boundary's text argument handling.
 *
 * A JavaScript string is a sequence of UTF-16 code units and may legally hold an
 * unpaired surrogate (`"\uD800"`), which has no UTF-8 spelling. `wasm-bindgen`
 * neutralizes each one to a single `U+FFFD` on the way into the compiled module, so
 * every code-unit offset stays the caller's. That substitution erases one distinction,
 * though: a non-printable lone surrogate and a printable literal `"\uFFFD"` arrive
 * identically. The printability-sensitive entry points therefore pass the surrogate
 * positions across as a mask, and the module classifies those positions as
 * non-printable whatever printable replacement now occupies them.
 *
 * A valid high+low pair is a single astral scalar, not a lone surrogate: it survives the
 * encoder as one scalar and is never masked. The indices reported here are **Unicode
 * scalar** indices into the encoded text, which is the unit the module's folding,
 * printability and origin maps count in.
 */

/**
 * The scalar indices of the unpaired UTF-16 surrogates in `text`, or `undefined` when
 * every scalar is well formed.
 *
 * `undefined` is the fast path: ES2024 `String.prototype.isWellFormed()` is a native
 * C++ scan in V8 and JSC, so an ordinary string costs one native call, no JavaScript
 * loop and no allocation. Only a string that actually holds a lone surrogate walks the
 * code units, and only such a string allocates a mask.
 */
export function loneSurrogateScalarIndices(text: string): Uint32Array | undefined {
  if (typeof text.isWellFormed === "function" && text.isWellFormed()) {
    return undefined;
  }
  let indices: number[] | undefined;
  // The scalar index the current code unit encodes to: one per code unit, except a
  // valid high+low pair, which encodes to one scalar across two units.
  let scalar = 0;
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        index += 1;
        scalar += 1;
        continue;
      }
      (indices ??= []).push(scalar);
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      (indices ??= []).push(scalar);
    }
    scalar += 1;
  }
  // A runtime without `isWellFormed` reaches here for well-formed text too: an empty
  // walk reports "no mask", never a mask of nothing.
  return indices === undefined ? undefined : Uint32Array.from(indices);
}
