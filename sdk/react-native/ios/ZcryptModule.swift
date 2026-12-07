import ExpoModulesCore

/// The JavaScript face of the Rust library (see `src/native.ts`). Each function forwards to the
/// uniffi binding of the same name (`Generated/zcrypt_react_native.swift`). Expo runs an
/// AsyncFunction off the JavaScript thread, so a proof never blocks the UI.
public class ZcryptModule: Module {
  public func definition() -> ModuleDefinition {
    Name("ZcryptReactNative")

    // Every iOS device and simulator the xcframework serves is arm64, and it has a slice for each.
    Constant("supported") { true }

    AsyncFunction("sdkVersion") { sdkVersion() }
    AsyncFunction("describeAddress") { (text: String) throws -> String in try call { try describeAddress(text: text) } }
    AsyncFunction("parseAmount") { (text: String) throws -> String in try call { try parseAmount(text: text) } }
    AsyncFunction("formatAmount") { (atomic: String) throws -> String in
      try call { try formatAmount(atomicUnits: atomic) }
    }
    AsyncFunction("fee") { fee() }
    AsyncFunction("nodePaths") { nodePaths() }
    AsyncFunction("txSearchPath") { (from: Int, to: Int, page: Int) -> String in
      txSearchPath(from: UInt64(from), to: UInt64(to), page: UInt32(page))
    }
    AsyncFunction("leavesPath") { (from: Int) -> String in leavesPath(from: UInt64(from)) }
    AsyncFunction("parseLeafPage") { (json: String) throws -> Int in try call { Int(try parseLeafPage(json: json)) } }
    AsyncFunction("nodeInfo") { (status: String, chainId: String) throws -> String in
      try call { try nodeInfo(statusJson: status, chainIdJson: chainId) }
    }
    AsyncFunction("storeSummary") { (store: Data) throws -> String in try call { try storeSummary(store: store) } }

    Class("Session", ZcryptSession.self) {
      Constructor { ZcryptSession() }
      AsyncFunction("openSeed") { (s: ZcryptSession, seed: Data) throws in
        s.open(try call { try Session.fromSeed(seed: seed) })
      }
      AsyncFunction("openMnemonic") { (s: ZcryptSession, phrase: String, passphrase: String) throws in
        s.open(try call { try Session.fromMnemonic(phrase: phrase, passphrase: passphrase) })
      }
      AsyncFunction("address") { (s: ZcryptSession) throws -> String in try call { try s.session().address() } }
      AsyncFunction("close") { (s: ZcryptSession) in s.release() }
      AsyncFunction("isOpen") { (s: ZcryptSession) -> Bool in s.isOpen() }
      AsyncFunction("openStore") { (s: ZcryptSession, status: String, chainId: String, saved: Data?, birthHeight: Int?) throws -> String in
        try call {
          try s.session().openStore(
            statusJson: status, chainIdJson: chainId, saved: saved, birthHeight: birthHeight.map { UInt64($0) })
        }
      }
      AsyncFunction("storeJson") { (s: ZcryptSession) throws -> String in try call { try s.session().storeJson() } }
      AsyncFunction("summary") { (s: ZcryptSession) throws -> String in try call { try s.session().summary() } }
      AsyncFunction("restartOffers") { (s: ZcryptSession, latestHeight: Int) throws -> String in
        try call { try s.session().restartOffers(latestHeight: UInt64(latestHeight)) }
      }
      AsyncFunction("restart") { (s: ZcryptSession, birthday: String, latestHeight: Int) throws -> String in
        try call { try s.session().restart(birthday: birthday, latestHeight: UInt64(latestHeight)) }
      }
      AsyncFunction("confirmNothingEarlier") { (s: ZcryptSession) throws -> String in
        try call { try s.session().confirmNothingEarlier() }
      }
      AsyncFunction("scanBegin") { (s: ZcryptSession) throws in try call { try s.session().scanBegin() } }
      AsyncFunction("scanAddPage") { (s: ZcryptSession, page: String) throws -> String in
        try call { try s.session().scanAddPage(pageJson: page) }
      }
      AsyncFunction("scanCommit") { (s: ZcryptSession, coveredTo: Int, partial: Bool) throws -> String in
        try call { try s.session().scanCommit(coveredTo: UInt64(coveredTo), partial: partial) }
      }
      AsyncFunction("leavesCount") { (s: ZcryptSession) throws -> Int in try call { Int(try s.session().leavesCount()) } }
      AsyncFunction("leavesAppend") { (s: ZcryptSession, json: String) throws -> Int in
        try call { Int(try s.session().leavesAppend(json: json)) }
      }
      AsyncFunction("leavesStillValid") { (s: ZcryptSession, json: String) throws -> Bool in
        try call { try s.session().leavesStillValid(json: json) }
      }
      AsyncFunction("planTransfer") { (s: ZcryptSession, to: String, amount: String) throws -> String in
        try call { try s.session().planTransfer(to: to, amountAtomic: amount) }
      }
      AsyncFunction("discardPlan") { (s: ZcryptSession) throws in try call { try s.session().discardPlan() } }
      AsyncFunction("proveTransfer") { (s: ZcryptSession) throws -> String in try call { try s.session().proveTransfer() } }
      AsyncFunction("recordBroadcast") { (s: ZcryptSession, answer: String) throws -> String in
        try call { try s.session().recordBroadcast(answerJson: answer) }
      }
    }
  }
}

/// One JavaScript `Session`: holds the Rust session once it is opened. Closing wipes the keys in
/// Rust; so does the JavaScript object being garbage-collected.
public final class ZcryptSession: SharedObject {
  private let lock = NSLock()
  private var inner: Session?

  func open(_ session: Session) {
    lock.lock()
    defer { lock.unlock() }
    inner?.wipe()
    inner = session
  }

  func session() throws -> Session {
    lock.lock()
    defer { lock.unlock() }
    guard let inner else { throw zcryptException(kind: "closed", detail: "the ZCrypt session is not open") }
    return inner
  }

  func isOpen() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return inner?.isOpen() ?? false
  }

  func release() {
    lock.lock()
    defer { lock.unlock() }
    inner?.wipe()
    inner = nil
  }

  public override func sharedObjectDidRelease() {
    release()
  }
}

/// Rejects with code `ERR_ZCRYPT_<KIND>`, which `src/errors.ts` maps back to the kind.
private func zcryptException(kind: String, detail: String) -> Exception {
  let code = "ERR_ZCRYPT_" + kind.uppercased().replacingOccurrences(of: "-", with: "_")
  return Exception(name: "ZcryptError", description: detail, code: code)
}

private func call<T>(_ body: () throws -> T) throws -> T {
  do {
    return try body()
  } catch let ZcryptError.Failed(kind, detail) {
    throw zcryptException(kind: kind, detail: detail)
  }
}
