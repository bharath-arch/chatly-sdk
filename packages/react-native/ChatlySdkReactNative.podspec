require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|
  s.name         = "ChatlySdkReactNative"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.homepage     = package["homepage"]
  s.license      = package["license"]
  s.authors      = package["author"]

  s.platforms    = { :ios => min_ios_version_supported }
  s.source       = { :git => "https://github.com/bharath-arch/chatly-sdk.git", :tag => "#{s.version}" }

  s.source_files = "ios/*.{h,mm}"
  s.frameworks = "Security"

  # The Rust library as a dynamic framework: CocoaPods embeds it in the app
  # and signs it with the app's identity.
  s.vendored_frameworks = "ios/chatly_crypto.xcframework"
  # Opens the Rust library. A missing pod here is the
  # earliest sign that @ubjs/react-native is not a direct dependency of the app.
  s.dependency "UbjsReactNative"

  install_modules_dependencies(s)
end
