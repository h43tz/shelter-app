Pod::Spec.new do |s|
  s.name           = 'ShelterNetwork'
  s.version        = '1.0.0'
  s.summary        = 'Local network discovery for Shelter'
  s.description    = 'IPv4 interfaces, ICMP ping, and LAN host identification for iOS'
  s.license        = 'MIT'
  s.author         = 'Shelter'
  s.homepage       = 'https://github.com/dpirlo/shelter-app'
  s.platforms      = { :ios => '16.4' }
  s.source         = { :git => '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.source_files = "**/*.{h,m,swift}"
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }
end
