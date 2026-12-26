const invokedName = process.argv[1]?.split(/[\\/]/).pop();
export const cliName = invokedName === 'envoy-ts' || invokedName === 'envoy-typescript'
  ? invokedName
  : 'envoy';
