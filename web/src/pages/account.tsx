// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Plus } from 'lucide-react'
import { useState } from 'react'
import { Confirm, CopyButton, FormError, Load, Page, When } from '@/components/app/common'
import { Button } from '@/components/ui/button'
import { Field, Input, Select } from '@/components/ui/form'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { Alert, Card, CardHead, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call } from '@/lib/api'
import { useSave } from './project/settings'

export function Account() {
  const q = useQuery({ queryKey: ['tokens'], queryFn: () => call(api.GET('/me/tokens')) })
  const qc = useQueryClient()
  const toast = useToast()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [days, setDays] = useState('90')
  const [secret, setSecret] = useState('')
  const s = useSave(['tokens'])
  return (
    <Page title="API tokens" hint="A token acts as you, with everything you may do, except create more tokens.">
      <Card className="max-w-3xl"><CardHead title="Your tokens" action={<Button size="sm" onClick={() => { setName(''); setSecret(''); setOpen(true) }}><Plus aria-hidden />New token</Button>} />
        <Load q={q}>{(list) => !list.length ? <Empty icon={<KeyRound />} title="You have no tokens" /> : <Table label="Tokens"><thead><tr><Th>Name</Th><Th>Created</Th><Th>Expires</Th><Th>Last used</Th><Th><span className="sr-only">Revoke</span></Th></tr></thead><tbody>{list.map((t) => <tr key={t.id}><Td className="font-medium">{t.name}</Td><Td><When at={t.createdAt} /></Td><Td><When at={t.expiresAt} /></Td><Td><When at={t.lastUsedAt} /></Td>
          <Td className="text-right"><Confirm title={`Revoke ${t.name}?`} text={<p>Whatever uses it stops working at once.</p>} action="Revoke" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Revoke ${t.name}`}>Revoke</Button>} run={async () => { await call(api.DELETE('/me/tokens/{tokenId}', { params: { path: { tokenId: t.id } } })); toast('The token was revoked.'); await qc.invalidateQueries({ queryKey: ['tokens'] }) }} /></Td></tr>)}</tbody></Table>}</Load></Card>
      <Dialog open={open} onOpenChange={setOpen} title={secret ? 'Your new token' : 'New token'}>
        {secret ? <div className="space-y-4"><Alert tone="warn">Copy it now. It is shown only once.</Alert><p className="flex items-center gap-2 rounded-lg bg-subtle p-3"><Mono className="min-w-0 flex-1 break-all">{secret}</Mono><CopyButton text={secret} label="Copy the token" /></p><Actions><Button onClick={() => setOpen(false)}>Done</Button></Actions></div> : (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void s.save(async () => { const r = await call(api.POST('/me/tokens', { body: { name: name.trim(), expiresInDays: +days } })); setSecret(r.secret) }, 'The token was created.') }}>
            <Field label="Name" required hint="What will use it">{(a) => <Input {...a} maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
            <Field label="Expires after">{(a) => <Select {...a} value={days} onChange={(e) => setDays(e.target.value)}>{[7, 30, 90, 180, 365].map((d) => <option key={d} value={d}>{d} days</option>)}</Select>}</Field>
            <FormError error={s.error} /><Actions><Button variant="outline" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" busy={s.busy}>Create</Button></Actions></form>)}
      </Dialog>
    </Page>
  )
}
