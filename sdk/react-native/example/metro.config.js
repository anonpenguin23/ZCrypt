// Resolves react-native-zcrypt from the package one directory up, and React and React Native
// only from this app, so the package's own dev dependencies are never bundled twice.
const path = require("path");
const { getDefaultConfig } = require("expo/metro-config");

const config = getDefaultConfig(__dirname);
const sdk = path.resolve(__dirname, "..");

config.watchFolders = [sdk];
config.resolver.nodeModulesPaths = [path.resolve(__dirname, "node_modules")];
config.resolver.blockList = [
  ...Array.from(config.resolver.blockList ?? []),
  new RegExp(`${path.join(sdk, "node_modules")}/.*`),
];

module.exports = config;
