import {describe,expect,it} from 'vitest';
import {inspectionInput,inspectionUrl} from '@/lib/urlscan-policy';
import {parseUrlscan} from '@/lib/urlscan-parser';

describe('External website inspection consent and confidentiality',()=>{
  it('rejects submission without explicit consent',()=>{
    expect(inspectionInput.safeParse({url:'https://example.com',visibility:'private'}).success).toBe(false);
    expect(inspectionInput.safeParse({url:'https://example.com',consent:false}).success).toBe(false);
    expect(inspectionInput.safeParse({url:'https://example.com',consent:true}).success).toBe(true);
  });
  it('defaults authorised submissions to private visibility',()=>{
    expect(inspectionInput.parse({url:'https://example.com',consent:true}).visibility).toBe('private');
  });
  it('never allows confidential query URLs to become public or unlisted',()=>{
    for(const visibility of ['public','unlisted'] as const) expect(()=>inspectionUrl('https://example.com/?token=confidential',visibility)).toThrow();
    expect(inspectionUrl('https://example.com/?token=confidential','private').search).toBe('?token=confidential');
  });
  it('blocks private targets before external submission',()=>{
    expect(()=>inspectionUrl('http://127.0.0.1','private')).toThrow();
    expect(()=>inspectionUrl('http://192.168.1.1','private')).toThrow();
  });
});
const task={uuid:'01a23544-6a9e-7444-96d1-a409ddb76325',time:'2026-12-02T05:40:06Z',visibility:'private'};
describe('Actual observation parsing',()=>{
  it('keeps missing verdicts, headers, redirect observations and counts unknown',()=>{
    const r=parseUrlscan({task,page:{url:'https://example.com/',domain:'example.com'}});
    expect(r.verdict.malicious).toBeNull();expect(r.headersInspected).toBe(false);expect(r.redirectsInspected).toBe(false);expect(r.stats.requests).toBeNull();
  });
  it('uses final document headers and recorded redirects, not subresource headers',()=>{
    const r=parseUrlscan({task,page:{url:'https://example.com/',domain:'example.com',status:'200'},data:{requests:[
      {request:{type:'Image',request:{url:'https://example.com/a.png'}},response:{response:{url:'https://example.com/a.png',headers:{'x-frame-options':'DENY'},status:200}}},
      {request:{type:'Document',primaryRequest:true,request:{url:'https://example.com/'}},requests:[{redirectResponse:{url:'http://example.com/',status:301}}],response:{response:{url:'https://example.com/',headers:{'Content-Security-Policy':"default-src 'self'"},status:200}}},
    ]}});
    expect(r.redirects).toEqual([{url:'http://example.com/',status:301}]);
    expect(r.headers.find(h=>h.name==='content-security-policy')?.present).toBe(true);
    expect(r.headers.find(h=>h.name==='x-frame-options')?.present).toBe(false);
    expect(r.stats.requests).toBe(2);
  });
});
