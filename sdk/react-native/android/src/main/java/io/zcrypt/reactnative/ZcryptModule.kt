package io.zcrypt.reactnative

import android.os.Build
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.sharedobjects.SharedObject
import uniffi.zcrypt_react_native.Session
import uniffi.zcrypt_react_native.ZcryptException
import uniffi.zcrypt_react_native.describeAddress
import uniffi.zcrypt_react_native.fee
import uniffi.zcrypt_react_native.formatAmount
import uniffi.zcrypt_react_native.leavesPath
import uniffi.zcrypt_react_native.nodeInfo
import uniffi.zcrypt_react_native.nodePaths
import uniffi.zcrypt_react_native.parseAmount
import uniffi.zcrypt_react_native.parseLeafPage
import uniffi.zcrypt_react_native.sdkVersion
import uniffi.zcrypt_react_native.storeSummary
import uniffi.zcrypt_react_native.txSearchPath

/**
 * The JavaScript face of the Rust library (see `src/native.ts`). Each function forwards to the
 * uniffi binding of the same name (generated into `android/generated/kotlin`). Expo runs an
 * AsyncFunction off the JavaScript thread, so a proof never blocks the UI.
 */
class ZcryptModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("ZcryptReactNative")

    // The library is built for these ABIs only; a 32-bit phone has none of them.
    Constant("supported") { Build.SUPPORTED_ABIS.firstOrNull() in RUST_ABIS }

    AsyncFunction("sdkVersion") { sdkVersion() }
    AsyncFunction("describeAddress") { text: String -> call { describeAddress(text) } }
    AsyncFunction("parseAmount") { text: String -> call { parseAmount(text) } }
    AsyncFunction("formatAmount") { atomic: String -> call { formatAmount(atomic) } }
    AsyncFunction("fee") { fee() }
    AsyncFunction("nodePaths") { nodePaths() }
    AsyncFunction("txSearchPath") { from: Long, to: Long, page: Int ->
      txSearchPath(from.toULong(), to.toULong(), page.toUInt())
    }
    AsyncFunction("leavesPath") { from: Long -> leavesPath(from.toULong()) }
    AsyncFunction("parseLeafPage") { json: String -> call { parseLeafPage(json).toLong() } }
    AsyncFunction("nodeInfo") { status: String, chainId: String -> call { nodeInfo(status, chainId) } }
    AsyncFunction("storeSummary") { store: ByteArray -> call { storeSummary(store) } }

    Class("Session", ZcryptSession::class) {
      Constructor { ZcryptSession() }
      AsyncFunction("openSeed") { s: ZcryptSession, seed: ByteArray -> s.open(call { Session.fromSeed(seed) }) }
      AsyncFunction("openMnemonic") { s: ZcryptSession, phrase: String, passphrase: String ->
        s.open(call { Session.fromMnemonic(phrase, passphrase) })
      }
      AsyncFunction("address") { s: ZcryptSession -> call { s.session().address() } }
      AsyncFunction("close") { s: ZcryptSession -> s.release() }
      AsyncFunction("isOpen") { s: ZcryptSession -> s.isOpen() }
      AsyncFunction("openStore") { s: ZcryptSession, status: String, chainId: String, saved: ByteArray?, birthHeight: Long? ->
        call { s.session().openStore(status, chainId, saved, birthHeight?.toULong()) }
      }
      AsyncFunction("storeJson") { s: ZcryptSession -> call { s.session().storeJson() } }
      AsyncFunction("summary") { s: ZcryptSession -> call { s.session().summary() } }
      AsyncFunction("restartOffers") { s: ZcryptSession, latestHeight: Long ->
        call { s.session().restartOffers(latestHeight.toULong()) }
      }
      AsyncFunction("restart") { s: ZcryptSession, birthday: String, latestHeight: Long ->
        call { s.session().restart(birthday, latestHeight.toULong()) }
      }
      AsyncFunction("confirmNothingEarlier") { s: ZcryptSession -> call { s.session().confirmNothingEarlier() } }
      AsyncFunction("scanBegin") { s: ZcryptSession -> call { s.session().scanBegin() } }
      AsyncFunction("scanAddPage") { s: ZcryptSession, page: String -> call { s.session().scanAddPage(page) } }
      AsyncFunction("scanCommit") { s: ZcryptSession, coveredTo: Long, partial: Boolean ->
        call { s.session().scanCommit(coveredTo.toULong(), partial) }
      }
      AsyncFunction("leavesCount") { s: ZcryptSession -> call { s.session().leavesCount().toLong() } }
      AsyncFunction("leavesAppend") { s: ZcryptSession, json: String -> call { s.session().leavesAppend(json).toLong() } }
      AsyncFunction("leavesStillValid") { s: ZcryptSession, json: String -> call { s.session().leavesStillValid(json) } }
      AsyncFunction("planTransfer") { s: ZcryptSession, to: String, amount: String ->
        call { s.session().planTransfer(to, amount) }
      }
      AsyncFunction("discardPlan") { s: ZcryptSession -> call { s.session().discardPlan() } }
      AsyncFunction("proveTransfer") { s: ZcryptSession -> call { s.session().proveTransfer() } }
      AsyncFunction("recordBroadcast") { s: ZcryptSession, answer: String -> call { s.session().recordBroadcast(answer) } }
    }
  }
}

/**
 * One JavaScript `Session`: holds the Rust session once it is opened. Closing wipes the keys in
 * Rust and frees the native object; so does the JavaScript object being garbage-collected.
 */
class ZcryptSession : SharedObject() {
  @Volatile private var inner: Session? = null

  fun open(session: Session) {
    synchronized(this) {
      inner?.let { it.wipe(); it.destroy() }
      inner = session
    }
  }

  fun session(): Session = inner ?: throw ZcryptCodedException("closed", "the ZCrypt session is not open", null)

  fun isOpen(): Boolean = inner?.isOpen() == true

  fun release() {
    synchronized(this) {
      inner?.let { it.wipe(); it.destroy() }
      inner = null
    }
  }

  override fun sharedObjectDidRelease() = release()
}

/** The ABIs the library is built for (`scripts/build-rust.mjs`). */
private val RUST_ABIS = setOf("arm64-v8a", "x86_64")

/** Rejects with code `ERR_ZCRYPT_<KIND>`, which `src/errors.ts` maps back to the kind. */
private class ZcryptCodedException(kind: String, message: String, cause: Throwable?) :
  CodedException("ERR_ZCRYPT_" + kind.uppercase().replace('-', '_'), message, cause)

private inline fun <T> call(body: () -> T): T =
  try {
    body()
  } catch (e: ZcryptException.Failed) {
    throw ZcryptCodedException(e.kind, e.detail, e)
  }
