module.exports = {
  preset: 'ts-jest',
  // The frontend source is imported by the browser/server contract test; it is checked by the frontend's own tsc.
  transform: { '^.+\\.ts$': ['ts-jest', { diagnostics: { exclude: ['**/frontend/**'] } }] },
  testEnvironment: 'node',
  // Enrolling users retries the (unavailable) CA and database before falling back to mocks, which is slow.
  testTimeout: 60000,
  testMatch: ['**/test/**/*.spec.ts'],
  moduleFileExtensions: ['ts', 'js', 'json'],
  collectCoverage: true,
  coverageDirectory: 'coverage',
  coveragePathIgnorePatterns: ['/node_modules/', '/test/']
};
