import { describe, expect, it } from "vitest";

import { fromNativeError, isZcryptError, ZcryptError } from "../errors";

describe("fromNativeError", () => {
  it("maps the module's codes back to the core's kinds", () => {
    const native = Object.assign(new Error("not enough ZCRYPT: 1 spendable"), { code: "ERR_ZCRYPT_INSUFFICIENT_FUNDS" });
    const err = fromNativeError(native);
    expect(err).toBeInstanceOf(ZcryptError);
    expect(err).toMatchObject({ kind: "insufficient-funds", message: "not enough ZCRYPT: 1 spendable", cause: native });
    expect(isZcryptError(err, "insufficient-funds")).toBe(true);
    expect(isZcryptError(err, "amount")).toBe(false);
    expect(fromNativeError(Object.assign(new Error("x"), { code: "ERR_ZCRYPT_CHAIN_MISMATCH" }))).toMatchObject({
      kind: "chain-mismatch",
    });
    expect(fromNativeError(Object.assign(new Error("x"), { code: "ERR_ZCRYPT_ACCOUNT_MISMATCH" }))).toMatchObject({
      kind: "account-mismatch",
    });
  });

  it("passes through what is not one of the module's own rejections", () => {
    const other = Object.assign(new Error("x"), { code: "ERR_MODULE_NOT_FOUND" });
    expect(fromNativeError(other)).toBe(other);
    const unknown = Object.assign(new Error("x"), { code: "ERR_ZCRYPT_SOMETHING_NEW" });
    expect(fromNativeError(unknown)).toBe(unknown);
    expect(fromNativeError("text")).toBe("text");
    expect(fromNativeError(null)).toBe(null);
  });
});
