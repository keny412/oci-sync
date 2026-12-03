// SPDX-License-Identifier: Apache-2.0

import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Logo } from '@/components/app/layout'
import { FormError } from '@/components/app/common'
import { Button } from '@/components/ui/button'
import { Field, Input } from '@/components/ui/form'
import { Card } from '@/components/ui/surface'
import { api, call } from '@/lib/api'

export function Login() {
  const qc = useQueryClient()
  const [username, setUser] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(undefined)
    try { qc.setQueryData(['me'], await call(api.POST('/auth/login', { body: { username, password } }))) } catch (x) { setError(x); setPassword('') } finally { setBusy(false) }
  }
  return (
    <main className="grid min-h-dvh place-items-center p-4">
      <div className="w-full max-w-sm space-y-6">
        <div className="flex flex-col items-center gap-3"><Logo className="size-14" /><h1 className="text-2xl font-semibold tracking-tight">Sign in to OCI Sync</h1></div>
        <Card className="p-6"><form onSubmit={submit} className="space-y-4">
          <FormError error={error} />
          <Field label="Username">{(a) => <Input {...a} name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required maxLength={128} value={username} onChange={(e) => setUser(e.target.value)} />}</Field>
          <Field label="Password">{(a) => <Input {...a} name="password" type="password" autoComplete="current-password" required maxLength={1024} value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
          <Button type="submit" className="w-full" busy={busy}>Sign in</Button>
        </form></Card>
      </div>
    </main>
  )
}
