const path = require('path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

const connectivityRoot = path.resolve(__dirname, '../packages/connectivity');

const config = {
  watchFolders: [connectivityRoot],
  resolver: {
    nodeModulesPaths: [
      path.resolve(__dirname, 'node_modules'),
      path.resolve(connectivityRoot, 'node_modules'),
    ],
    extraNodeModules: {
      '@freerein/connectivity': path.resolve(connectivityRoot, 'src'),
    },
  },
};

module.exports = mergeConfig(getDefaultConfig(__dirname), config);

