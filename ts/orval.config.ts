import { defineConfig } from 'orval'
export default defineConfig({
  signer: { input: 'contracts/signer.public.yaml', output: { schemas: 'src/contracts/generated/signer', clean: true, tsconfig: './tsconfig.json' } },
})
