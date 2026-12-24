import ast, asyncio, inspect, linecache, sys
sys.path.insert(0, '')
src = open('.plimsoll/cell.py', encoding='utf-8').read()
linecache.cache['cell'] = (len(src), None, src.splitlines(True), 'cell')
tree = ast.parse(src, 'cell', 'exec')
ns = {'__name__': '__main__', '__builtins__': __builtins__}
flags = ast.PyCF_ALLOW_TOP_LEVEL_AWAIT
last = []
if tree.body and isinstance(tree.body[-1], ast.Expr):
    last = [compile(ast.Expression(tree.body.pop().value), 'cell', 'eval', flags=flags)]
parts = [compile(tree, 'cell', 'exec', flags=flags)] + last
loop = asyncio.new_event_loop()
async def awaited():
    for part in parts:
        value = eval(part, ns)
        if inspect.isawaitable(value):
            value = await value
    return value
if any(part.co_flags & inspect.CO_COROUTINE for part in parts):
    value = loop.run_until_complete(awaited())
else:
    for part in parts:
        value = eval(part, ns)
    if inspect.isawaitable(value):
        value = loop.run_until_complete(value)
if value is not None:
    print(repr(value))
