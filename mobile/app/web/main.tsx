import {AppRegistry, type RootTag} from 'react-native';
import App from '../App';

// Browser entry (remote access plan 11): the same App as Android, rendered by react-native-web.
AppRegistry.registerComponent('FreeRein', () => App);
const rootTag = document.getElementById('root');
if (!rootTag) {
  throw new Error('FreeRein: #root element is missing from index.html');
}
// react-native-web takes a DOM element as rootTag; React Native's own types only know native root tags.
AppRegistry.runApplication('FreeRein', {rootTag: rootTag as unknown as RootTag, initialProps: {}});
