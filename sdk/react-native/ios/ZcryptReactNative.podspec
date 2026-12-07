require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'ZcryptReactNative'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.license        = package['license']
  s.author         = package['author']
  s.homepage       = 'https://github.com/echelonlabsresearch/ZCrypt/tree/mainnet/sdk/react-native'
  s.platforms      = { :ios => '16.0' }
  s.source         = { git: 'https://github.com/echelonlabsresearch/ZCrypt.git' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }

  # Built by scripts/build-rust.mjs ios and shipped in the npm package: the static library for
  # device and simulator with its C header and module map, and the Swift bindings uniffi
  # generates from it. Neither is committed: both come from the Rust sources.
  s.vendored_frameworks = 'ZcryptReactNative.xcframework'
  s.source_files = '*.swift', 'Generated/*.swift'

  # Apple's required-reason API rules (ITMS-91053): a static pod is not scanned on its own, so its
  # manifest ships as a resource bundle that Xcode merges into the app's privacy report.
  s.resource_bundles = { 'ZcryptReactNative_privacy' => ['PrivacyInfo.xcprivacy'] }
end
