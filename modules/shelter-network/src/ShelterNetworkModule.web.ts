import { registerWebModule, NativeModule } from 'expo';

// ShelterNetworkModule is not available on the web platform.
class ShelterNetworkModule extends NativeModule<{}> {}

export default registerWebModule(ShelterNetworkModule, 'ShelterNetworkModule');
