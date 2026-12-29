// Calls of the Objective-C runtime through the stubs of a Mach-O library,
// written for these tests. Only the names are those of the runtime.
typedef struct object object;
extern object *objc_retain(object *);
extern void objc_release(object *);
extern object *objc_autoreleaseReturnValue(object *);
extern void objc_storeStrong(object **, object *);
extern object *objc_storeWeak(object **, object *);

// The second argument of the call is the one this function got.
void sets(object **all, object *one) {
    objc_storeStrong(all + 1, one);
    all[3] = one;
}
object *sets_weak(object **all, object *one) {
    return objc_storeWeak(all + 3, one);
}
object *keeps(object **all) {
    object *one = objc_retain(all[1]);
    all[2] = one;
    objc_release(all[0]);
    return one;
}
object *gives(object **all) {
    return objc_autoreleaseReturnValue(objc_retain(all[1]));
}
