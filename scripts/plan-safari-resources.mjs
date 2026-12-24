import {readSync} from 'node:fs';
import {safariManifest,safariAssets} from '../extension/safari-package.js';

// Input paths and output publication belong to the descriptor-based assembler.
// This process only projects bounded JSON through the actual manifest factory.
try{
 const chunks=[];let size=0;
 while(true){const chunk=Buffer.alloc(4096),count=readSync(0,chunk,0,chunk.length,null);if(!count){break;}size+=count;if(size>65536){throw Error();}chunks.push(chunk.subarray(0,count));}
 const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 if(!input||Array.isArray(input)||Object.keys(input).length!==2||!Object.hasOwn(input,'base')||!Object.hasOwn(input,'options')){throw Error();}
 process.stdout.write(JSON.stringify({schema:1,manifest:safariManifest(input.base,input.options),assets:[...safariAssets]},null,2)+'\n');
}catch{process.stderr.write('Invalid Safari resource plan\n');process.exitCode=2;}
