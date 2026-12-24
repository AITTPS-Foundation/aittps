import { runDemo } from './run.ts';

// `npm run demo`: starts the host and the agent, then prints each step.
runDemo().then(
  () => {
    console.log('\nDemo finished.');
  },
  (error: unknown) => {
    console.error(error instanceof Error ? error.message : 'Demo failed.');
    process.exitCode = 1;
  },
);
