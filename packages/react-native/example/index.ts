import 'chatly-sdk-react-native';
import { registerRootComponent } from 'expo';
import { createElement, useEffect, useState } from 'react';
import { Text } from 'react-native';
import { runAll } from './checks';

/** Logs cut long lines, so the result goes out in numbered pieces. */
function report(result: unknown) {
  const text = btoa(encodeURIComponent(JSON.stringify(result)));
  const pieces = text.match(/.{1,600}/g) ?? [];
  // Release builds only log errors on iOS
  pieces.forEach((piece, i) => console.error(`CHATLY-RESULT ${i + 1}/${pieces.length} ${piece} `));
}

function App() {
  const [status, setStatus] = useState('Running…');
  useEffect(() => {
    void runAll().then((result) => {
      report(result);
      setStatus('error' in result ? String(result.error) : 'All checks passed');
    });
  }, []);
  return createElement(Text, { style: { marginTop: 80, marginHorizontal: 20, fontSize: 18 } }, status);
}

registerRootComponent(App);
