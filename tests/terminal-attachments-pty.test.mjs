import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createRequire } from 'node:module';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

const require = createRequire(import.meta.url);
test('owned real Electron PTY accepts direct paths and staged clipboard bytes only as pending input until explicit Enter', { skip: process.platform !== 'darwin', timeout: 15000 }, async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-attachment-pty-')));
  const input = 'stty -echo; printf "%s\\n" ATTACHMENT_READY; IFS= read -r line; printf "%s" "$line" > "$HOME/received-path"; IFS= read -r line; printf "%s" "$line" > "$HOME/received-bytes"; printf "%s\\n" ATTACHMENT_DONE; exit\r';
  const worker = `
import assert from 'node:assert/strict';
import path from 'node:path';
import {mkdir,readFile,readdir,stat,truncate,writeFile} from 'node:fs/promises';
import {EventEmitter} from 'node:events';
import {createRequire} from 'node:module';
import {TerminalAttachments,quoteTerminalAttachmentPath} from ${JSON.stringify(new URL('../electron/terminal-attachments.mjs', import.meta.url).href)};
const require=createRequire(${JSON.stringify(import.meta.url)}), pty=require('node-pty');
const root=${JSON.stringify(root)}, profilesDir=path.join(root,'profiles'), home=path.join(root,'home');
await mkdir(profilesDir);await mkdir(path.join(profilesDir,'owned'));await mkdir(home);
const largePath=path.join(root,'large attachment.bin');await writeFile(largePath,'');await truncate(largePath,20*1024*1024+1);
const child=pty.spawn('/bin/zsh',['-f'],{name:'xterm-256color',cols:80,rows:24,cwd:home,env:{HOME:home,ZDOTDIR:home,PATH:'/usr/bin:/bin',TERM:'xterm-256color'}});
let output='',exited=false;child.onData(data=>{output+=data});child.onExit(()=>{exited=true});
const wait=async check=>{const until=Date.now()+5000;while(!(await check())){if(Date.now()>until)throw new Error('owned PTY fixture deadline');await new Promise(resolve=>setTimeout(resolve,5));}};
try {
  child.write(${JSON.stringify(input)});
  await wait(()=>child.process==='zsh'&&output.includes('ATTACHMENT_READY\\r\\n'));
  const sessionId='term_'+'a'.repeat(32),pathTransferId='b'.repeat(32),bytesTransferId='c'.repeat(32);
  const session={sessionId,profileId:'owned',kind:'shell',status:'running',pty:child,abortController:new AbortController()};
  const owner=Object.assign(new EventEmitter(),{isDestroyed:()=>false});
  const terminal={profilesDir,ready:Promise.resolve(),session:()=>session,write:async({data})=>{child.write(data);return {accepted:true}}};
  assert.equal(child.process,'zsh');
  const attachments=new TerminalAttachments({terminal});
  const pathResult=await attachments.stage({sessionId,transferId:pathTransferId,files:[{name:'ignored.bin',path:largePath}]},{window:owner});
  assert.equal(pathResult.quotedPaths,quoteTerminalAttachmentPath(largePath)+' ');
  await attachments.finish({sessionId,transferId:pathTransferId,accepted:true},{window:owner});
  await new Promise(resolve=>setTimeout(resolve,80));
  assert.equal(await stat(path.join(home,'received-path')).then(()=>true,()=>false),false,'no automatic Enter for direct paths');
  assert.deepEqual(await readdir(path.join(profilesDir,'owned','attachments')).catch(()=>[]),[]);
  child.write('\\r');
  await wait(()=>stat(path.join(home,'received-path')).then(()=>true,()=>false));
  const bytesResult=await attachments.stage({sessionId,transferId:bytesTransferId,files:[{name:'proof.png',bytes:new Uint8Array([1,2,3])}]},{window:owner});
  await attachments.finish({sessionId,transferId:bytesTransferId,accepted:true},{window:owner});
  await new Promise(resolve=>setTimeout(resolve,80));
  assert.equal(await stat(path.join(home,'received-bytes')).then(()=>true,()=>false),false,'no automatic Enter for staged bytes');
  child.write('\\r');await wait(()=>exited);
  assert.equal(await readFile(path.join(home,'received-path'),'utf8'),pathResult.quotedPaths);
  assert.equal(await readFile(path.join(home,'received-bytes'),'utf8'),bytesResult.quotedPaths);
  assert.equal((await stat(largePath)).size,20*1024*1024+1);
  const batches=await readdir(path.join(profilesDir,'owned','attachments'));assert.equal(batches.length,1);
  assert.deepEqual([...await readFile(path.join(profilesDir,'owned','attachments',batches[0],'1-proof.png'))],[1,2,3]);
  process.stdout.write('ATTACHMENT_PTY_OK\\n');
} finally { if(!exited){child.kill();await wait(()=>exited).catch(()=>child.kill('SIGKILL'));} }
`;
  try {
    const { stdout } = await promisify(execFile)(require('electron'), ['--input-type=module', '-e', worker], { env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' }, timeout: 12000, maxBuffer: 65536 });
    assert.match(stdout, /ATTACHMENT_PTY_OK/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
